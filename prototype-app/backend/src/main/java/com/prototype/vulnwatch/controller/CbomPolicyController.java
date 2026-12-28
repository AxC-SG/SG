package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.security.SensitiveTenantAction;
import com.prototype.vulnwatch.service.RequestActorService;
import com.prototype.vulnwatch.service.WorkspaceService;
import com.prototype.vulnwatch.service.cbom.CbomPolicyService;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService;
import com.prototype.vulnwatch.service.cbom.PqcPolicyProfileService;
import java.time.LocalDate;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Tenant PQC policy (plan B6, B7): the profile selection with tighten-only overrides, and library overrides. */
@RestController
@RequestMapping("/api/bom/cbom")
public class CbomPolicyController {

    static final String READERS = "hasAnyRole('TENANT_ADMIN','INVENTORY_ADMIN','SECURITY_ANALYST','READ_ONLY_AUDITOR')";

    public record DeadlineBody(LocalDate deprecateAfter, LocalDate disallowAfter) { }

    public record ProfileBody(String id, String name, int version, String citationUrl, String description,
                              Map<CbomCryptoFunctionClass, DeadlineBody> deadlines, int minimumClassicalBits,
                              int hndlSecrecyYears, boolean custom) {
        static ProfileBody of(PqcPolicyProfileService.Profile profile) {
            Map<CbomCryptoFunctionClass, DeadlineBody> deadlines = new EnumMap<>(CbomCryptoFunctionClass.class);
            profile.deadlines().forEach((function, deadline) ->
                    deadlines.put(function, new DeadlineBody(deadline.deprecateAfter(), deadline.disallowAfter())));
            return new ProfileBody(profile.id(), profile.name(), profile.version(), profile.citationUrl(),
                    profile.description(), deadlines, profile.minimumClassicalBits(), profile.hndlSecrecyYears(), profile.custom());
        }
    }

    public record OverridesBody(Map<CbomCryptoFunctionClass, DeadlineBody> deadlines, Integer minimumClassicalBits,
                                Integer hndlSecrecyYears) {
        PqcPolicyProfileService.Overrides toOverrides() {
            Map<CbomCryptoFunctionClass, PqcPolicyProfileService.Deadline> parsed = new EnumMap<>(CbomCryptoFunctionClass.class);
            if (deadlines != null) deadlines.forEach((function, deadline) -> {
                if (deadline != null) parsed.put(function, new PqcPolicyProfileService.Deadline(deadline.deprecateAfter(), deadline.disallowAfter()));
            });
            return new PqcPolicyProfileService.Overrides(parsed, minimumClassicalBits, hndlSecrecyYears);
        }

        static OverridesBody of(PqcPolicyProfileService.Overrides overrides) {
            Map<CbomCryptoFunctionClass, DeadlineBody> deadlines = new EnumMap<>(CbomCryptoFunctionClass.class);
            overrides.deadlines().forEach((function, deadline) ->
                    deadlines.put(function, new DeadlineBody(deadline.deprecateAfter(), deadline.disallowAfter())));
            return new OverridesBody(deadlines, overrides.minimumClassicalBits(), overrides.hndlSecrecyYears());
        }
    }

    public record PolicyProfileResponse(List<ProfileBody> profiles, String profileId, int profileVersion,
                                        OverridesBody overrides, int maxEvidenceAgeDays, ProfileBody effective, String updatedBy,
                                        java.time.Instant updatedAt, Integer reevaluatedCboms) { }

    public record PolicyProfileRequest(String profileId, OverridesBody overrides, Integer maxEvidenceAgeDays) { }

    public record LibraryOverridesResponse(List<CryptoLibraryCatalogService.Entry> catalog,
                                           List<CryptoLibraryCatalogService.Override> overrides) { }

    public record LibraryOverrideBody(String purlName, CryptoLibraryCatalogService.OverrideStatus status, String note,
                                      String mlKemMinVersion, String mlDsaMinVersion, String slhDsaMinVersion, String hybridTlsMinVersion,
                                      CryptoLibraryCatalogService.OverrideEvidence evidence) { }

    private final WorkspaceService workspace;
    private final RequestActorService actors;
    private final PqcPolicyProfileService profiles;
    private final CryptoLibraryCatalogService libraries;
    private final CbomPolicyService policy;

    public CbomPolicyController(WorkspaceService workspace, RequestActorService actors, PqcPolicyProfileService profiles,
                                CryptoLibraryCatalogService libraries, CbomPolicyService policy) {
        this.workspace = workspace;
        this.actors = actors;
        this.profiles = profiles;
        this.libraries = libraries;
        this.policy = policy;
    }

    @GetMapping("/policy-profile")
    @PreAuthorize(READERS)
    public PolicyProfileResponse profile() {
        return response(profiles.selection(workspace.getWorkspace()), null);
    }

    @PutMapping("/policy-profile")
    @PreAuthorize("hasRole('TENANT_ADMIN')")
    @SensitiveTenantAction("cbom.policy_profile.updated")
    public PolicyProfileResponse updateProfile(@RequestBody PolicyProfileRequest request) {
        if (request == null || request.profileId() == null || request.profileId().isBlank()) {
            throw new IllegalArgumentException("profileId is required.");
        }
        CbomPolicyService.ProfileChange change = policy.selectProfile(workspace.getWorkspace(), request.profileId().trim(),
                request.overrides() == null ? null : request.overrides().toOverrides(), request.maxEvidenceAgeDays(),
                actors.currentActor().userId());
        return response(change.selection(), change.reevaluatedCboms());
    }

    @GetMapping("/library-overrides")
    @PreAuthorize(READERS)
    public LibraryOverridesResponse libraryOverrides() {
        return new LibraryOverridesResponse(libraries.catalog(), libraries.overrides(workspace.getWorkspace()));
    }

    @PutMapping("/library-overrides")
    @PreAuthorize("hasRole('TENANT_ADMIN')")
    @SensitiveTenantAction("cbom.library_overrides.updated")
    public LibraryOverridesResponse updateLibraryOverrides(@RequestBody List<LibraryOverrideBody> request) {
        Tenant tenant = workspace.getWorkspace();
        List<CryptoLibraryCatalogService.Override> overrides = (request == null ? List.<LibraryOverrideBody>of() : request).stream()
                .map(body -> new CryptoLibraryCatalogService.Override(body.purlName(), body.status(), body.note(), null, null,
                        body.mlKemMinVersion(), body.mlDsaMinVersion(), body.slhDsaMinVersion(), body.hybridTlsMinVersion(), body.evidence()))
                .toList();
        policy.replaceLibraryOverrides(tenant, overrides, actors.currentActor().userId());
        return new LibraryOverridesResponse(libraries.catalog(), libraries.overrides(tenant));
    }

    /** A loosening override names every problem, so the settings panel can show them all. */
    @ExceptionHandler(PqcPolicyProfileService.InvalidOverrideException.class)
    public ResponseEntity<Map<String, Object>> invalid(PqcPolicyProfileService.InvalidOverrideException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of(
                "code", "PROFILE_OVERRIDE_REJECTED", "error", ex.getMessage(), "problems", ex.problems()));
    }

    private PolicyProfileResponse response(PqcPolicyProfileService.Selection selection, Integer reevaluated) {
        return new PolicyProfileResponse(profiles.profiles().stream().map(ProfileBody::of).toList(), selection.profileId(),
                selection.profileVersion(), OverridesBody.of(selection.overrides()), selection.maxEvidenceAgeDays(),
                ProfileBody.of(selection.effective()),
                selection.updatedBy(), selection.updatedAt(), reevaluated);
    }
}
