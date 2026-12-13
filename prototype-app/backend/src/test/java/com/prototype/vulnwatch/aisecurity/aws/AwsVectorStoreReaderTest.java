package com.prototype.vulnwatch.aisecurity.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.document.Document;

class AwsVectorStoreReaderTest {
    @Test
    void onlyPoliciesThatNameTheCollectionDecide() {
        assertEquals(true, AwsVectorStoreReader.openToPublic(List.of(policy("collection", "collection/docs", true)), "docs"));
        assertEquals(true, AwsVectorStoreReader.openToPublic(List.of(policy("collection", "collection/do*", true)), "docs"));
        assertEquals(false, AwsVectorStoreReader.openToPublic(List.of(policy("collection", "collection/docs", false)), "docs"));
        assertEquals(true, AwsVectorStoreReader.openToPublic(List.of(policy("collection", "collection/docs", false),
                policy("collection", "collection/*", true)), "docs"));
        assertNull(AwsVectorStoreReader.openToPublic(List.of(policy("collection", "collection/other", true)), "docs"));
        assertNull(AwsVectorStoreReader.openToPublic(List.of(policy("dashboard", "collection/docs", true)), "docs"));
        assertNull(AwsVectorStoreReader.openToPublic(List.of(), "docs"));
    }

    private static Document policy(String type, String resource, boolean open) {
        Document rule = Document.mapBuilder().putString("ResourceType", type)
                .putList("Resource", list -> list.addString(resource)).build();
        return Document.listBuilder().addDocument(Document.mapBuilder().putDocument("Rules",
                Document.listBuilder().addDocument(rule).build()).putBoolean("AllowFromPublic", open).build()).build();
    }
}
