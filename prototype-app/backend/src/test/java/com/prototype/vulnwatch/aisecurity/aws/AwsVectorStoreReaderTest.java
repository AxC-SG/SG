package com.prototype.vulnwatch.aisecurity.aws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

    @Test
    void aKeyOfYourOwnIsOnlyProvedByAKmsKeyForTheCollection() {
        assertEquals(true, AwsVectorStoreReader.customerManagedKey(List.of(encryption("collection/docs", false, "arn:aws:kms:k")), "docs"));
        assertEquals(false, AwsVectorStoreReader.customerManagedKey(List.of(encryption("collection/do*", true, null)), "docs"));
        assertNull(AwsVectorStoreReader.customerManagedKey(List.of(encryption("collection/other", false, "arn:aws:kms:k")), "docs"));
        assertNull(AwsVectorStoreReader.customerManagedKey(List.of(encryption("collection/docs", false, "arn:aws:kms:k"),
                encryption("collection/*", true, null)), "docs"), "Two policies that disagree prove nothing");
        assertNull(AwsVectorStoreReader.customerManagedKey(List.of(), "docs"));
    }

    @Test
    void onlyPrincipalsInTheCollectionsAccountStayInsideTheBoundary() {
        String own = "arn:aws:iam::111122223333:role/kb";
        assertTrue(AwsVectorStoreReader.principalsInAccount(List.of(access("collection", "collection/docs", own,
                "saml/111122223333/idp/user/a")), "docs", "111122223333"));
        assertFalse(AwsVectorStoreReader.principalsInAccount(List.of(access("collection", "collection/docs", own,
                "arn:aws:iam::999988887777:role/other")), "docs", "111122223333"));
        assertFalse(AwsVectorStoreReader.principalsInAccount(List.of(access("index", "index/docs/*", "*")), "docs", "111122223333"));
        assertFalse(AwsVectorStoreReader.principalsInAccount(List.of(access("index", "index/*/*", "arn:aws:iam::999988887777:root")),
                "docs", "111122223333"), "A wildcard index pattern covers the collection");
        assertTrue(AwsVectorStoreReader.principalsInAccount(List.of(access("collection", "collection/other",
                "arn:aws:iam::999988887777:role/other")), "docs", "111122223333"), "A policy for another collection grants nothing here");
        assertTrue(AwsVectorStoreReader.principalsInAccount(List.of(), "docs", "111122223333"));
    }

    private static Document encryption(String resource, boolean awsOwned, String key) {
        Document rule = Document.mapBuilder().putString("ResourceType", "collection")
                .putList("Resource", list -> list.addString(resource)).build();
        var builder = Document.mapBuilder().putDocument("Rules", Document.listBuilder().addDocument(rule).build());
        if (awsOwned) builder.putBoolean("AWSOwnedKey", true);
        if (key != null) builder.putString("KmsARN", key);
        return builder.build();
    }

    private static Document access(String type, String resource, String... principals) {
        Document rule = Document.mapBuilder().putString("ResourceType", type)
                .putList("Resource", list -> list.addString(resource)).build();
        return Document.listBuilder().addDocument(Document.mapBuilder()
                .putDocument("Rules", Document.listBuilder().addDocument(rule).build())
                .putList("Principal", list -> { for (String principal : principals) list.addString(principal); }).build()).build();
    }

    private static Document policy(String type, String resource, boolean open) {
        Document rule = Document.mapBuilder().putString("ResourceType", type)
                .putList("Resource", list -> list.addString(resource)).build();
        return Document.listBuilder().addDocument(Document.mapBuilder().putDocument("Rules",
                Document.listBuilder().addDocument(rule).build()).putBoolean("AllowFromPublic", open).build()).build();
    }
}
