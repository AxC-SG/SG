package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.LinkedHashSet;

/** Optional, document-declared locations. Paths are evidence text, never fetched or executed. */
public final class CbomSourceLocations {
    private static final ObjectMapper JSON = new ObjectMapper();
    private CbomSourceLocations() { }

    public static String extract(JsonNode component) {
        JsonNode values = component.path("evidence").path("occurrences");
        if (!values.isArray()) values = values.path("occurrence");
        if (values.isObject()) values = JSON.createArrayNode().add(values);
        ArrayNode result = JSON.createArrayNode();
        var seen = new LinkedHashSet<String>();
        for (JsonNode value : values) {
            String location = value.path("location").asText("");
            if (location.isBlank()) continue;
            ObjectNode row = JSON.createObjectNode().put("location", location);
            integer(row, "line", value.path("line"), 1);
            if (!row.has("line")) integer(row, "line", value.path("lineRange").path("start"), 1);
            integer(row, "endLine", value.path("lineRange").path("end"), 1);
            integer(row, "offset", value.path("offset"), 0);
            for (String field : new String[]{"bom-ref", "additionalContext"}) {
                if (value.path(field).isTextual()) row.put(field, value.path(field).asText());
            }
            if (seen.add(row.toString())) result.add(row);
        }
        return result.toString();
    }

    private static void integer(ObjectNode row, String field, JsonNode value, int minimum) {
        if (value.isIntegralNumber() && value.canConvertToInt() && value.intValue() >= minimum) row.put(field, value.intValue());
        else if (value.isTextual() && value.asText().matches("[0-9]{1,9}")) {
            int number = Integer.parseInt(value.asText());
            if (number >= minimum) row.put(field, number);
        }
    }

    public static JsonNode read(String value) {
        if (value == null || value.isBlank()) return JSON.createArrayNode();
        try {
            JsonNode node = JSON.readTree(value);
            return node != null && node.isArray() ? node : JSON.createArrayNode();
        } catch (java.io.IOException invalid) {
            throw new IllegalArgumentException("Invalid stored CBOM source locations", invalid);
        }
    }

    /** True when every location of the first list is also in the second, comparing file, line and offset. */
    static boolean within(String locations, String others) {
        var known = new LinkedHashSet<String>();
        for (JsonNode row : read(others)) known.add(place(row));
        for (JsonNode row : read(locations)) if (!known.contains(place(row))) return false;
        return true;
    }

    static java.util.Set<String> files(String locations) {
        var result = new LinkedHashSet<String>();
        for (JsonNode row : read(locations)) result.add(row.path("location").asText());
        return result;
    }

    private static String place(JsonNode row) {
        return row.path("location").asText() + "|" + row.path("line").asText() + "|" + row.path("offset").asText();
    }

    public static String appendEvidence(String evidence, String locations) {
        JsonNode rows = read(locations);
        if (rows.isEmpty()) return evidence;
        try {
            JsonNode original = evidence == null ? null : JSON.readTree(evidence);
            ObjectNode payload = original instanceof ObjectNode object ? object.deepCopy() : JSON.createObjectNode();
            if (original != null && !original.isObject()) payload.set("declaredEvidence", original);
            payload.set("sourceLocations", rows);
            return payload.toString();
        } catch (java.io.IOException invalid) {
            throw new IllegalArgumentException("Invalid crypto finding evidence", invalid);
        }
    }
}
