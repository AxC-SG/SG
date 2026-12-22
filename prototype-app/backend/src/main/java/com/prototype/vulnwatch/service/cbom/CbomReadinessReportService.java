package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.AuditEventService;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.util.HtmlUtils;

/**
 * Application readiness report (plan B8, schema 2.0), produced on demand from the readiness row. Each report carries the
 * profile, the rule-package digest and a SHA-256 checksum of its JSON body, so a copy handed to an auditor can be checked.
 */
@Service
public class CbomReadinessReportService {

    public static final String SCHEMA = "scoutgrid.cbom.application-readiness/2.0";

    public enum Format { JSON, CSV, HTML, PDF }

    public record Report(String filename, String contentType, byte[] body, String checksum) { }

    private final CbomReadinessQueryService queries;
    private final CbomRulePackageService rulePackages;
    private final ObjectMapper mapper;
    private final AuditEventService audit;

    public CbomReadinessReportService(CbomReadinessQueryService queries, CbomRulePackageService rulePackages, ObjectMapper mapper,
                                      AuditEventService audit) {
        this.queries = queries;
        this.rulePackages = rulePackages;
        this.mapper = mapper;
        this.audit = audit;
    }

    public static Format format(String value) {
        if (value == null || value.isBlank()) return Format.JSON;
        try {
            return Format.valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("format must be json, csv, html or pdf.");
        }
    }

    @Transactional
    public Optional<Report> applicationReport(Tenant tenant, UUID assetId, Format format) {
        Optional<CbomReadinessQueryService.Detail> found = queries.detail(tenant, assetId);
        if (found.isEmpty()) return Optional.empty();
        CbomReadinessQueryService.Detail detail = found.get();
        CbomRulePackageService.EffectivePackage rules = rulePackages.effective(tenant);
        ObjectNode body = mapper.createObjectNode();
        body.put("schema", SCHEMA);
        body.put("generatedAt", Instant.now().toString());
        body.set("application", mapper.valueToTree(detail.application()));
        body.set("functionCounts", detail.functionCounts());
        body.set("blockers", detail.blockers());
        body.set("libraries", detail.libraries());
        ObjectNode confidence = body.putObject("confidenceInputs");
        confidence.put("completeness", detail.completeness());
        if (detail.freshnessDays() != null) confidence.put("freshnessDays", detail.freshnessDays()); else confidence.putNull("freshnessDays");
        confidence.put("coverage", detail.coverage());
        ObjectNode profile = body.putObject("profile");
        profile.put("id", detail.profileId());
        if (detail.profileVersion() != null) profile.put("version", detail.profileVersion()); else profile.putNull("version");
        ObjectNode pkg = body.putObject("rulePackage");
        pkg.put("id", rules.id());
        pkg.put("version", rules.version());
        pkg.put("digest", rules.digest());
        body.set("sourceBomIds", mapper.valueToTree(detail.sourceBomIds()));
        String checksum = sha256(json(body));
        body.put("checksum", "sha256:" + checksum);
        String slug = detail.application().identifier() == null ? assetId.toString()
                : detail.application().identifier().replaceAll("[^A-Za-z0-9._-]", "_");
        Report report = switch (format) {
            case JSON -> new Report("pqc-readiness-" + slug + ".json", "application/json", json(body).getBytes(StandardCharsets.UTF_8), checksum);
            case CSV -> new Report("pqc-readiness-" + slug + ".csv", "text/csv", csv(body).getBytes(StandardCharsets.UTF_8), checksum);
            case HTML -> new Report("pqc-readiness-" + slug + ".html", "text/html", html(body).getBytes(StandardCharsets.UTF_8), checksum);
            case PDF -> new Report("pqc-readiness-" + slug + ".pdf", "application/pdf", pdf(html(body)), checksum);
        };
        audit.record("cbom.application.report_generated", "asset", assetId.toString(),
                "{\"format\":\"" + format.name() + "\",\"checksum\":\"sha256:" + checksum + "\"}");
        return Optional.of(report);
    }

    private String csv(JsonNode body) {
        JsonNode app = body.path("application");
        StringBuilder out = new StringBuilder("section,item,value\n");
        row(out, "application", "name", app.path("name").asText());
        row(out, "application", "identifier", app.path("identifier").asText());
        row(out, "application", "state", app.path("state").asText());
        row(out, "application", "confidence", app.path("confidence").asText());
        row(out, "application", "hndlExposed", app.path("hndlExposed").asText());
        row(out, "application", "nextDeadline", app.path("nextDeadline").asText(""));
        body.path("functionCounts").fields().forEachRemaining(fn -> fn.getValue().fields().forEachRemaining(cls ->
                row(out, "function", fn.getKey() + "/" + cls.getKey(), cls.getValue().asText())));
        for (JsonNode blocker : body.path("blockers")) row(out, "blocker", blocker.path("kind").asText(), blocker.path("detail").asText());
        for (JsonNode library : body.path("libraries")) {
            row(out, "library", library.path("library").asText() + " " + library.path("version").asText(""), library.path("status").asText());
        }
        row(out, "profile", body.path("profile").path("id").asText(""), body.path("profile").path("version").asText(""));
        row(out, "rulePackage", body.path("rulePackage").path("version").asText(), body.path("rulePackage").path("digest").asText());
        row(out, "report", "checksum", body.path("checksum").asText());
        return out.toString();
    }

    private static void row(StringBuilder out, String section, String item, String value) {
        out.append(cell(section)).append(',').append(cell(item)).append(',').append(cell(value)).append('\n');
    }

    /** CSV cell; a leading formula character is neutralised so the report cannot run as a spreadsheet formula. */
    static String cell(String value) {
        String text = value == null ? "" : value;
        if (!text.isEmpty() && "=+-@".indexOf(text.charAt(0)) >= 0) text = "'" + text;
        return text.contains(",") || text.contains("\"") || text.contains("\n") ? '"' + text.replace("\"", "\"\"") + '"' : text;
    }

    private String html(JsonNode body) {
        JsonNode app = body.path("application");
        StringBuilder out = new StringBuilder("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/><title>PQC readiness: ")
                .append(e(app.path("name").asText())).append("</title><style>body{font-family:system-ui,sans-serif;margin:2rem}"
                + "table{border-collapse:collapse}td,th{border:1px solid #999;padding:4px 8px;text-align:left}</style></head><body>")
                .append("<h1>PQC readiness: ").append(e(app.path("name").asText())).append("</h1>")
                .append("<p>State: <strong>").append(e(app.path("state").asText())).append("</strong> · confidence ")
                .append(e(app.path("confidence").asText())).append("% · HNDL exposed: ").append(app.path("hndlExposed").asBoolean() ? "yes" : "no")
                .append(" · next deadline: ").append(e(app.path("nextDeadline").asText("none"))).append("</p>");
        out.append("<h2>Blockers</h2><ul>");
        for (JsonNode blocker : body.path("blockers")) {
            out.append("<li><strong>").append(e(blocker.path("kind").asText())).append("</strong>: ").append(e(blocker.path("detail").asText())).append("</li>");
        }
        out.append("</ul><h2>By function</h2><table><tr><th>Function</th><th>Class</th><th>Count</th></tr>");
        body.path("functionCounts").fields().forEachRemaining(fn -> fn.getValue().fields().forEachRemaining(cls ->
                out.append("<tr><td>").append(e(fn.getKey())).append("</td><td>").append(e(cls.getKey())).append("</td><td>")
                        .append(cls.getValue().asInt()).append("</td></tr>")));
        out.append("</table><h2>Libraries</h2><table><tr><th>Library</th><th>Version</th><th>Status</th></tr>");
        for (JsonNode library : body.path("libraries")) {
            out.append("<tr><td>").append(e(library.path("library").asText())).append("</td><td>").append(e(library.path("version").asText("")))
                    .append("</td><td>").append(e(library.path("status").asText())).append("</td></tr>");
        }
        out.append("</table><p>Profile ").append(e(body.path("profile").path("id").asText(""))).append(" version ")
                .append(e(body.path("profile").path("version").asText(""))).append(" · rule package ")
                .append(e(body.path("rulePackage").path("version").asText())).append(" (").append(e(body.path("rulePackage").path("digest").asText()))
                .append(") · generated ").append(e(body.path("generatedAt").asText())).append("</p><p>Checksum of the JSON report: <code>")
                .append(e(body.path("checksum").asText())).append("</code></p></body></html>");
        return out.toString();
    }

    /** Renders the report HTML (well-formed XHTML, no external resources) to PDF with OpenHTMLtoPDF. */
    private static byte[] pdf(String html) {
        try (java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream()) {
            new com.openhtmltopdf.pdfboxout.PdfRendererBuilder().useFastMode().withHtmlContent(html, null).toStream(out).run();
            return out.toByteArray();
        } catch (java.io.IOException ex) {
            throw new IllegalStateException("Could not render the readiness report as PDF.", ex);
        }
    }

    private static String e(String value) {
        return HtmlUtils.htmlEscape(value == null ? "" : value);
    }

    private String json(JsonNode node) {
        try {
            return mapper.writeValueAsString(node);
        } catch (com.fasterxml.jackson.core.JsonProcessingException ex) {
            throw new IllegalStateException(ex);
        }
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
