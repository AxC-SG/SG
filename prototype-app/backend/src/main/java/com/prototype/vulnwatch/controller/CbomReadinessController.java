package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.SensitiveTenantAction;
import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.service.cbom.CbomApplicationReadinessService;
import com.prototype.vulnwatch.service.cbom.CbomReadinessQueryService;
import java.util.UUID;
import com.fasterxml.jackson.databind.JsonNode;
import com.prototype.vulnwatch.service.cbom.CbomExportService;
import com.prototype.vulnwatch.service.cbom.CbomReadinessReportService;
import com.prototype.vulnwatch.service.cbom.CbomRereadService;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Application PQC readiness (plan B4): the portfolio list, its summary, one application, and its data lifetime. */
@RestController
@RequestMapping("/api/bom/cbom/applications")
public class CbomReadinessController {

    public record DataSecrecyRequest(Integer dataSecrecyYears) { }

    private final WorkspaceService workspace;
    private final CbomReadinessQueryService queries;
    private final CbomApplicationReadinessService readiness;
    private final CbomExportService exports;
    private final CbomReadinessReportService reports;
    private final CbomRereadService rereads;

    public CbomReadinessController(WorkspaceService workspace, CbomReadinessQueryService queries,
                                   CbomApplicationReadinessService readiness, CbomExportService exports,
                                   CbomReadinessReportService reports, CbomRereadService rereads) {
        this.workspace = workspace;
        this.queries = queries;
        this.readiness = readiness;
        this.exports = exports;
        this.reports = reports;
        this.rereads = rereads;
    }

    /** The application's active CBOMs merged into one CycloneDX document, validated against the requested schema. */
    @GetMapping("/{assetId}/cbom")
    @PreAuthorize(CbomPolicyController.READERS)
    public ResponseEntity<JsonNode> exportCbom(@PathVariable UUID assetId, @RequestParam(defaultValue = "1.6") String specVersion) {
        JsonNode document = exports.export(workspace.getWorkspace(), assetId, specVersion)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Application not found."));
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename("cbom-" + assetId + ".cdx.json").build().toString())
                .contentType(MediaType.APPLICATION_JSON).body(document);
    }

    @GetMapping("/{assetId}/report")
    @PreAuthorize(CbomPolicyController.READERS)
    public ResponseEntity<byte[]> report(@PathVariable UUID assetId, @RequestParam(defaultValue = "json") String format) {
        CbomReadinessReportService.Report report = reports.applicationReport(workspace.getWorkspace(), assetId,
                CbomReadinessReportService.format(format))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No readiness for this application."));
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(report.filename()).build().toString())
                .header("X-Report-Checksum", "sha256:" + report.checksum())
                .contentType(MediaType.parseMediaType(report.contentType() + ";charset=UTF-8")).body(report.body());
    }

    @ExceptionHandler(CbomExportService.ExportInvalidException.class)
    public ResponseEntity<java.util.Map<String, Object>> exportInvalid(CbomExportService.ExportInvalidException ex) {
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(java.util.Map.of("code", "CBOM_EXPORT_INVALID",
                "error", ex.getMessage(), "issues", ex.issues()));
    }

    @GetMapping
    @PreAuthorize(CbomPolicyController.READERS)
    public CbomReadinessQueryService.Page list(@RequestParam(required = false) String state,
                                               @RequestParam(required = false) String department,
                                               @RequestParam(required = false) String environment,
                                               @RequestParam(required = false) String criticality,
                                               @RequestParam(required = false) UUID ownerTeamId,
                                               @RequestParam(required = false) Boolean hndl,
                                               @RequestParam(required = false) String q,
                                               @RequestParam(required = false) String cursor,
                                               @RequestParam(defaultValue = "50") int limit) {
        return queries.list(workspace.getWorkspace(),
                new CbomReadinessQueryService.Filter(state, department, environment, criticality, ownerTeamId, hndl, q), cursor, limit);
    }

    @GetMapping("/summary")
    @PreAuthorize(CbomPolicyController.READERS)
    public CbomReadinessQueryService.Summary summary(@RequestParam(required = false) String state,
                                                     @RequestParam(required = false) String department,
                                                     @RequestParam(required = false) String environment,
                                                     @RequestParam(required = false) String criticality,
                                                     @RequestParam(required = false) UUID ownerTeamId,
                                                     @RequestParam(required = false) Boolean hndl,
                                                     @RequestParam(required = false) String q) {
        return queries.summary(workspace.getWorkspace(),
                new CbomReadinessQueryService.Filter(state, department, environment, criticality, ownerTeamId, hndl, q));
    }

    @GetMapping("/{assetId}")
    @PreAuthorize(CbomPolicyController.READERS)
    public CbomReadinessQueryService.Detail detail(@PathVariable UUID assetId) {
        return queries.detail(workspace.getWorkspace(), assetId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No readiness for this application."));
    }

    /** Reads the original file of one of the application's CBOMs again, for details an older reader did not keep. */
    @PostMapping("/{assetId}/cbom/reread")
    @PreAuthorize("hasAnyRole('TENANT_ADMIN','INVENTORY_ADMIN')")
    @SensitiveTenantAction("cbom.document.reread_requested")
    public CbomRereadService.Result reread(@PathVariable UUID assetId, @RequestBody(required = false) byte[] body) throws java.io.IOException {
        return rereads.reread(workspace.getWorkspace(), assetId, body);
    }

    @PutMapping("/{assetId}/data-secrecy")
    @PreAuthorize("hasAnyRole('TENANT_ADMIN','INVENTORY_ADMIN')")
    @SensitiveTenantAction("cbom.application.data_secrecy_updated")
    public CbomReadinessQueryService.Detail updateDataSecrecy(@PathVariable UUID assetId, @RequestBody DataSecrecyRequest request) {
        Tenant tenant = workspace.getWorkspace();
        if (!readiness.setDataSecrecyYears(tenant, assetId, request == null ? null : request.dataSecrecyYears())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Application not found.");
        }
        return queries.detail(tenant, assetId).orElseThrow();
    }
}
