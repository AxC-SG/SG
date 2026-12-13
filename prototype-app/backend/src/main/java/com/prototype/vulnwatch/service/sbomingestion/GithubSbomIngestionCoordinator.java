package com.prototype.vulnwatch.service.sbomingestion;

import com.prototype.vulnwatch.service.assetidentity.ApplicationIdentifierNormalizer;

import com.prototype.vulnwatch.client.GithubApiClient;
import com.prototype.vulnwatch.domain.BomType;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.GithubRepoIngestionResult;
import com.prototype.vulnwatch.dto.BomIngestionResultResponse;
import com.prototype.vulnwatch.dto.GithubSbomIngestionBatchResponse;
import com.prototype.vulnwatch.dto.GithubSbomIngestionRequest;
import com.prototype.vulnwatch.dto.SbomIngestionResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.repo.BomSourceRepository;
import com.prototype.vulnwatch.service.BomIngestionOrchestrator;
import com.prototype.vulnwatch.service.BomInventoryReadService;
import com.prototype.vulnwatch.service.SbomIngestionService;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.stereotype.Service;

@Service
public class GithubSbomIngestionCoordinator {

    private static final int MAX_AI_CONFIG_FILES = 200;
    private static final int MAX_AI_CONFIG_DECLARATIONS = 500;

    private final GithubApiClient githubApiClient;
    private final SbomFetchGuardService sbomFetchGuardService;
    private final SbomUploadSupportService sbomUploadSupportService;
    private final BomIngestionOrchestrator bomIngestionOrchestrator;
    private final BomSourceRepository bomSourceRepository;
    private final BomInventoryReadService bomInventoryReadService;
    private final ObjectMapper objectMapper;

    public GithubSbomIngestionCoordinator(
            GithubApiClient githubApiClient,
            SbomFetchGuardService sbomFetchGuardService,
            SbomUploadSupportService sbomUploadSupportService,
            BomIngestionOrchestrator bomIngestionOrchestrator,
            BomSourceRepository bomSourceRepository,
            BomInventoryReadService bomInventoryReadService,
            ObjectMapper objectMapper
    ) {
        this.githubApiClient = githubApiClient;
        this.sbomFetchGuardService = sbomFetchGuardService;
        this.sbomUploadSupportService = sbomUploadSupportService;
        this.bomIngestionOrchestrator = bomIngestionOrchestrator;
        this.bomSourceRepository = bomSourceRepository;
        this.bomInventoryReadService = bomInventoryReadService;
        this.objectMapper = objectMapper;
    }

    public GithubSbomIngestionBatchResponse ingestFromGithub(Tenant tenant, GithubSbomIngestionRequest request) throws IOException {
        String owner = normalize(request.owner());
        if (owner.isBlank()) {
            throw new IOException("GitHub owner/account is required");
        }

        boolean includeAllRepos = shouldIncludeAllRepos(request);
        AssetType assetType = request.assetType() == null ? AssetType.APPLICATION : request.assetType();

        List<GithubApiClient.GithubRepositoryRef> repositories;
        if (includeAllRepos) {
            repositories = githubApiClient.listAccountRepositories(owner);
        } else {
            String repo = normalize(request.repo());
            if (repo.isBlank()) {
                throw new IOException("GitHub repo is required for single-repository mode");
            }
            repositories = List.of(new GithubApiClient.GithubRepositoryRef(
                    owner,
                    repo,
                    owner + "/" + repo,
                    null,
                    false,
                    null));
        }

        if (repositories.isEmpty()) {
            throw new IOException("No GitHub repositories were discovered for account: " + owner);
        }

        int componentsIngested = 0;
        int findingsGenerated = 0;
        int repositoriesSucceeded = 0;
        int repositoriesFailed = 0;
        List<GithubRepoIngestionResult> results = new ArrayList<>();

        for (GithubApiClient.GithubRepositoryRef repository : repositories) {
            String repoOwner = normalize(repository.owner());
            String repoName = normalize(repository.repo());
            if (repoOwner.isBlank() || repoName.isBlank()) {
                continue;
            }

            String assetName = includeAllRepos
                    ? defaultGithubAssetName(repoOwner, repoName)
                    : resolveSingleGithubAssetName(repoOwner, repoName, request.assetName());
            String assetIdentifier = includeAllRepos
                    ? defaultGithubAssetIdentifier(repoOwner, repoName)
                    : resolveSingleGithubAssetIdentifier(repoOwner, repoName, request.assetIdentifier());

            try {
                BomIngestionResultResponse response = ingestFromGithubRepository(
                        tenant,
                        repoOwner,
                        repoName,
                        assetType,
                        assetName,
                        assetIdentifier
                );
                componentsIngested += response.componentCount();
                findingsGenerated += response.findingsGenerated();
                repositoriesSucceeded++;
                results.add(new GithubRepoIngestionResult(
                        repoOwner,
                        repoName,
                        assetIdentifier,
                        "SUCCESS",
                        response.componentCount(),
                        response.findingsGenerated(),
                        "Ingested successfully"
                ));
            } catch (IOException ex) {
                repositoriesFailed++;
                results.add(new GithubRepoIngestionResult(
                        repoOwner,
                        repoName,
                        assetIdentifier,
                        "FAILURE",
                        null,
                        null,
                        ex.getMessage()
                ));
            }
        }

        if (repositoriesSucceeded == 0) {
            String errorMessage = results.isEmpty()
                    ? "GitHub SBOM ingestion failed for all repositories"
                    : "GitHub SBOM ingestion failed for all repositories. Last error: "
                    + results.get(results.size() - 1).message();
            throw new IOException(errorMessage);
        }

        return new GithubSbomIngestionBatchResponse(
                repositories.size(),
                results.size(),
                repositoriesSucceeded,
                repositoriesFailed,
                componentsIngested,
                findingsGenerated,
                results
        );
    }

    public SbomIngestionService.GithubGhcrIngestionSummary ingestAllFromGithubContainerRegistry(
            Tenant tenant,
            String owner
    ) throws IOException {
        String normalizedOwner = normalize(owner);
        if (normalizedOwner.isBlank()) {
            throw new IOException("GitHub owner/account is required");
        }

        List<GithubApiClient.GithubContainerPackageRef> packages = githubApiClient.listContainerPackages(normalizedOwner);
        if (packages.isEmpty()) {
            throw new IOException("No GHCR container packages were discovered for account: " + normalizedOwner);
        }

        Map<String, DiscoveredGhcrImage> imagesByAssetIdentifier = new LinkedHashMap<>();
        for (GithubApiClient.GithubContainerPackageRef pkg : packages) {
            List<GithubApiClient.GithubContainerImageVersionRef> versions =
                    githubApiClient.listContainerImageVersions(normalizedOwner, pkg.packageName());
            for (GithubApiClient.GithubContainerImageVersionRef version : versions) {
                String digest = normalizeDigestToken(version.digest());
                if (digest.isBlank()) {
                    continue;
                }
                String imageRepository = sbomUploadSupportService.normalizeContainerRepository(version.imageRepository());
                if (imageRepository.isBlank()) {
                    continue;
                }
                String assetIdentifier = imageRepository + "@" + digest;
                imagesByAssetIdentifier.compute(assetIdentifier, (key, existing) -> {
                    if (existing == null) {
                        return new DiscoveredGhcrImage(
                                imageRepository,
                                digest,
                                selectPrimaryImageTag(version.tags())
                        );
                    }
                    return existing.mergeTags(version.tags());
                });
            }
        }

        if (imagesByAssetIdentifier.isEmpty()) {
            throw new IOException("No GHCR image digests with attestation candidates were discovered for account: " + normalizedOwner);
        }

        int componentsIngested = 0;
        int findingsGenerated = 0;
        int imagesSucceeded = 0;
        int imagesFailed = 0;
        List<SbomIngestionService.GithubGhcrImageIngestionResult> results = new ArrayList<>();
        Map<String, GithubApiClient.GithubAttestedSbomResponse> bulkAttestationsByAssetIdentifier = Map.of();

        try {
            bulkAttestationsByAssetIdentifier = githubApiClient.fetchAttestedSbomsForOwnerBulk(
                    normalizedOwner,
                    imagesByAssetIdentifier.values().stream()
                            .map(image -> new GithubApiClient.GithubAttestationLookup(image.imageRepository(), image.digest()))
                            .toList()
            );
        } catch (IOException ignored) {
            bulkAttestationsByAssetIdentifier = Map.of();
        }

        for (DiscoveredGhcrImage image : imagesByAssetIdentifier.values()) {
            String assetName = sbomUploadSupportService.defaultContainerAssetName(image.imageRepository());
            String assetIdentifier = image.imageRepository() + "@" + image.digest();
            try {
                GithubApiClient.GithubAttestedSbomResponse attestedSbom = bulkAttestationsByAssetIdentifier.get(assetIdentifier);
                BomIngestionResultResponse response = attestedSbom == null
                        ? ingestGithubAttestation(
                                tenant,
                                normalizedOwner,
                                "",
                                image.imageRepository(),
                                image.digest(),
                                image.primaryTag(),
                                assetName,
                                assetIdentifier
                        )
                        : ingestGithubAttestedSbom(
                                tenant,
                                normalizedOwner,
                                "",
                                image.imageRepository(),
                                image.digest(),
                                image.primaryTag(),
                                assetName,
                                assetIdentifier,
                                attestedSbom
                        );
                componentsIngested += response.componentCount();
                findingsGenerated += response.findingsGenerated();
                imagesSucceeded++;
                results.add(new SbomIngestionService.GithubGhcrImageIngestionResult(
                        image.imageRepository(),
                        assetIdentifier,
                        "SUCCESS",
                        response.componentCount(),
                        response.findingsGenerated(),
                        "Ingested successfully"
                ));
            } catch (IOException ex) {
                imagesFailed++;
                sbomUploadSupportService.recordGithubAttestationFailureEvidence(
                        tenant,
                        normalizedOwner,
                        "",
                        image.imageRepository(),
                        image.primaryTag(),
                        image.digest(),
                        assetName,
                        assetIdentifier,
                        ex.getMessage()
                );
                results.add(new SbomIngestionService.GithubGhcrImageIngestionResult(
                        image.imageRepository(),
                        assetIdentifier,
                        "FAILURE",
                        null,
                        null,
                        ex.getMessage()
                ));
            }
        }

        String failureSummary = summarizeGhcrFailures(results);
        int imagesProcessed = imagesSucceeded + imagesFailed;

        if (imagesSucceeded == 0) {
            throw new IOException(failureSummary == null
                    ? "GitHub GHCR SBOM ingestion failed for all discovered images"
                    : "GitHub GHCR SBOM ingestion failed for all discovered images. " + failureSummary);
        }

        return new SbomIngestionService.GithubGhcrIngestionSummary(
                imagesByAssetIdentifier.size(),
                imagesProcessed,
                imagesSucceeded,
                imagesFailed,
                componentsIngested,
                findingsGenerated,
                failureSummary,
                results
        );
    }

    public GithubSbomIngestionBatchResponse ingestBomFilesFromGithub(Tenant tenant, GithubSbomIngestionRequest request) throws IOException {
        String owner = normalize(request.owner());
        String repo = normalize(request.repo() == null ? "" : request.repo());
        if (owner.isBlank()) {
            throw new IOException("GitHub owner is required");
        }
        if (repo.isBlank()) {
            throw new IOException("GitHub repository is required for CBOM/AIBOM file scan");
        }

        BomType bomType = bomTypeForPath(request.path());
        AssetType assetType = request.assetType() == null ? AssetType.APPLICATION : request.assetType();
        String assetName = resolveSingleGithubAssetName(owner, repo, request.assetName());
        String assetIdentifier = resolveSingleGithubAssetIdentifier(owner, repo, request.assetIdentifier());

        List<GithubApiClient.GithubRepoFileRef> files;
        try {
            files = githubApiClient.listRepoBomFiles(owner, repo, bomType);
        } catch (IOException ex) {
            sbomUploadSupportService.recordGithubFetchFailureEvidence(
                    tenant, assetType, assetName, assetIdentifier, owner, repo,
                    owner + "/" + repo + " (tree scan)", ex.getMessage());
            throw ex;
        }

        if (files.isEmpty()) {
            throw new IOException("No " + bomType.name() + " files found in repository: " + owner + "/" + repo);
        }

        int componentsIngested = 0;
        int findingsGenerated = 0;
        int filesSucceeded = 0;
        int filesFailed = 0;
        List<GithubRepoIngestionResult> results = new ArrayList<>();

        for (GithubApiClient.GithubRepoFileRef file : files) {
            try {
                byte[] content = githubApiClient.fetchRepoFileContent(owner, repo, file.path());
                sbomFetchGuardService.ensurePayloadWithinLimit(content.length);

                String reference = owner + "/" + repo + "/" + file.path();
                Map<String, Object> evidence = new LinkedHashMap<>();
                evidence.put("ingestionMode", "github-repo-file");
                evidence.put("owner", owner);
                evidence.put("repo", repo);
                evidence.put("filePath", file.path());
                evidence.put("fileSha", file.sha());
                evidence.put("fetchedAt", Instant.now());

                SbomIngestionSourceMetadata metadata = new SbomIngestionSourceMetadata(
                        "GITHUB_REPO_FILE",
                        "github",
                        reference,
                        null,
                        null,
                        "application/json",
                        (long) content.length,
                        sbomUploadSupportService.toJson(evidence)
                );

                BomIngestionResultResponse result = bomIngestionOrchestrator.ingestGithubRepoBomFile(
                        tenant, bomType, assetType, assetName, assetIdentifier, content, metadata);
                componentsIngested += result.componentCount();
                findingsGenerated += result.findingsGenerated();
                filesSucceeded++;
                results.add(new GithubRepoIngestionResult(owner, repo, file.path(), "SUCCESS",
                        result.componentCount(), result.findingsGenerated(), "Ingested successfully"));
            } catch (IOException ex) {
                filesFailed++;
                results.add(new GithubRepoIngestionResult(owner, repo, file.path(), "FAILURE",
                        null, null, ex.getMessage()));
            }
        }

        if (filesSucceeded == 0) {
            String lastError = results.isEmpty() ? "No files could be ingested"
                    : results.get(results.size() - 1).message();
            throw new IOException("Failed to ingest any " + bomType.name() + " files from " + owner + "/" + repo + ". " + lastError);
        }

        return new GithubSbomIngestionBatchResponse(
                files.size(), results.size(), filesSucceeded, filesFailed,
                componentsIngested, findingsGenerated, results);
    }

    /**
     * Scans one repository's AI tool configuration (MCP server definitions and workflow actions) and reports the
     * packages with an exact version as components of the repository asset; everything else is listed as not
     * assessed. When nothing assessable remains, the previous scan is withdrawn rather than left standing.
     */
    public GithubSbomIngestionBatchResponse ingestAiConfigFromGithub(Tenant tenant, GithubSbomIngestionRequest request)
            throws IOException {
        String owner = normalize(request.owner());
        String repo = normalize(request.repo() == null ? "" : request.repo());
        if (owner.isBlank()) {
            throw new IOException("GitHub owner is required");
        }
        if (repo.isBlank()) {
            throw new IOException("GitHub repository is required for the AI configuration scan");
        }
        String assetName = resolveSingleGithubAssetName(owner, repo, request.assetName());
        String assetIdentifier = resolveSingleGithubAssetIdentifier(owner, repo, request.assetIdentifier());

        List<GithubApiClient.GithubRepoFileRef> files;
        try {
            files = githubApiClient.listRepoFiles(owner, repo, RepositoryAiConfigScanner::isScannedPath);
        } catch (IOException ex) {
            sbomUploadSupportService.recordGithubFetchFailureEvidence(
                    tenant, AssetType.APPLICATION, assetName, assetIdentifier, owner, repo,
                    owner + "/" + repo + " (AI configuration scan)", ex.getMessage());
            throw ex;
        }
        files = files.stream().sorted(java.util.Comparator.comparing(GithubApiClient.GithubRepoFileRef::path))
                .limit(MAX_AI_CONFIG_FILES).toList();

        List<GithubRepoIngestionResult> results = new ArrayList<>();
        List<RepositoryAiConfigScanner.Declaration> declarations = new ArrayList<>();
        List<Map<String, Object>> fileEvidence = new ArrayList<>();
        int filesFailed = 0;
        for (GithubApiClient.GithubRepoFileRef file : files) {
            try {
                byte[] content = githubApiClient.fetchRepoFileContent(owner, repo, file.path());
                sbomFetchGuardService.ensurePayloadWithinLimit(content.length);
                List<RepositoryAiConfigScanner.Declaration> found = RepositoryAiConfigScanner.scan(
                        file.path(), new String(content, java.nio.charset.StandardCharsets.UTF_8), objectMapper);
                declarations.addAll(found);
                fileEvidence.add(Map.of("path", file.path(), "sha", file.sha() == null ? "" : file.sha()));
                results.add(new GithubRepoIngestionResult(owner, repo, file.path(), "SUCCESS", found.size(), 0,
                        found.size() + " package declarations"));
            } catch (IOException ex) {
                filesFailed++;
                results.add(new GithubRepoIngestionResult(owner, repo, file.path(), "FAILURE", null, null, ex.getMessage()));
            }
        }
        if (!files.isEmpty() && filesFailed == files.size()) {
            throw new IOException("Failed to read any AI configuration file from " + owner + "/" + repo + ". "
                    + results.get(results.size() - 1).message());
        }

        Map<String, RepositoryAiConfigScanner.Declaration> assessable = new java.util.TreeMap<>();
        List<Map<String, Object>> declarationEvidence = new ArrayList<>();
        for (RepositoryAiConfigScanner.Declaration declaration : declarations) {
            if (declaration.assessable()) {
                assessable.putIfAbsent(declaration.purl(), declaration);
            } else {
                results.add(new GithubRepoIngestionResult(owner, repo, declaration.file(), "NOT_ASSESSED", null, null,
                        declaration.reference() + " is not pinned to an exact version (" + declaration.pinning() + ")"));
            }
            if (declarationEvidence.size() < MAX_AI_CONFIG_DECLARATIONS) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("kind", declaration.kind().name());
                entry.put("file", declaration.file());
                entry.put("ecosystem", declaration.ecosystem());
                entry.put("name", declaration.name());
                entry.put("version", declaration.version());
                entry.put("pinning", declaration.pinning().name());
                entry.put("reference", declaration.reference());
                declarationEvidence.add(entry);
            }
        }

        if (assessable.isEmpty()) {
            withdrawPreviousAiConfigScan(tenant, assetIdentifier);
            return new GithubSbomIngestionBatchResponse(files.size(), results.size(), files.size() - filesFailed,
                    filesFailed, 0, 0, results);
        }

        byte[] document = aiConfigDocument(assetName, assessable.values());
        sbomFetchGuardService.ensurePayloadWithinLimit(document.length);
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("ingestionMode", "github-ai-config");
        evidence.put("owner", owner);
        evidence.put("repo", repo);
        evidence.put("files", fileEvidence);
        evidence.put("declarations", declarationEvidence);
        evidence.put("fetchedAt", Instant.now());
        SbomIngestionSourceMetadata metadata = new SbomIngestionSourceMetadata(
                "GITHUB_REPOSITORY",
                "github",
                owner + "/" + repo,
                null,
                null,
                "application/json",
                (long) document.length,
                sbomUploadSupportService.toJson(evidence)
        );
        BomIngestionResultResponse result = bomIngestionOrchestrator.ingestGithubRepoAiConfig(
                tenant, assetName, assetIdentifier, document, metadata);
        return new GithubSbomIngestionBatchResponse(files.size(), results.size(), files.size() - filesFailed,
                filesFailed, result.componentCount(), result.findingsGenerated(), results);
    }

    private void withdrawPreviousAiConfigScan(Tenant tenant, String assetIdentifier) {
        bomSourceRepository.findBySourceKey(BomIngestionOrchestrator.githubAiConfigSourceKey(assetIdentifier))
                .map(source -> source.getCurrentBomId())
                .ifPresent(bomId -> bomInventoryReadService.softDelete(tenant, bomId));
    }

    /** A CycloneDX document of the assessable declarations, sorted and without timestamps so an unchanged scan is identical. */
    private byte[] aiConfigDocument(String assetName, java.util.Collection<RepositoryAiConfigScanner.Declaration> declarations)
            throws IOException {
        var root = objectMapper.createObjectNode();
        root.put("bomFormat", "CycloneDX");
        root.put("specVersion", "1.6");
        root.put("version", 1);
        root.putObject("metadata").putObject("component").put("type", "application").put("name", assetName);
        var components = root.putArray("components");
        for (RepositoryAiConfigScanner.Declaration declaration : declarations) {
            var component = components.addObject();
            component.put("type", "library");
            component.put("name", declaration.name());
            component.put("version", declaration.version());
            component.put("purl", declaration.purl());
            component.put("bom-ref", declaration.purl());
        }
        try {
            return objectMapper.writeValueAsBytes(root);
        } catch (Exception failure) {
            throw new IOException("Failed to build the AI configuration document", failure);
        }
    }

    private BomType bomTypeForPath(String path) {
        if (path == null) return BomType.SBOM;
        return switch (path.trim().toLowerCase(Locale.ROOT)) {
            case "repository/cbom" -> BomType.CBOM;
            case "repository/aibom" -> BomType.AI_BOM;
            default -> BomType.SBOM;
        };
    }

    private BomIngestionResultResponse ingestFromGithubRepository(
            Tenant tenant,
            String owner,
            String repo,
            AssetType assetType,
            String assetName,
            String assetIdentifier
    ) throws IOException {
        String endpoint = githubApiClient.buildGeneratedSbomEndpoint(owner, repo);
        GithubApiClient.GithubSbomResponse response;
        try {
            response = githubApiClient.fetchGeneratedSbom(owner, repo);
        } catch (IOException ex) {
            sbomUploadSupportService.recordGithubFetchFailureEvidence(
                    tenant,
                    assetType,
                    assetName,
                    assetIdentifier,
                    owner,
                    repo,
                    endpoint,
                    ex.getMessage()
            );
            throw ex;
        }

        byte[] content = response.payload();
        sbomFetchGuardService.ensurePayloadWithinLimit(content.length);

        String reference = owner + "/" + repo;
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("ingestionMode", "github-generated");
        evidence.put("owner", owner);
        evidence.put("repo", repo);
        evidence.put("apiUrl", response.endpoint());
        evidence.put("statusCode", response.statusCode());
        evidence.put("fetchedAt", Instant.now());

        SbomIngestionSourceMetadata metadata = new SbomIngestionSourceMetadata(
                "GITHUB_GENERATED",
                "github",
                reference,
                response.endpoint(),
                response.statusCode(),
                response.contentType(),
                response.contentLength(),
                sbomUploadSupportService.toJson(evidence)
        );

        return bomIngestionOrchestrator.ingestGithubRepository(
                tenant,
                new GithubSbomIngestionRequest(owner, repo, false, assetType, assetName, assetIdentifier, null),
                content,
                metadata
        );
    }

    private BomIngestionResultResponse ingestGithubAttestation(
            Tenant tenant,
            String owner,
            String repo,
            String imageRepository,
            String normalizedDigest,
            String imageTag,
            String assetName,
            String assetIdentifier
    ) throws IOException {
        GithubApiClient.GithubAttestedSbomResponse response = repo == null || repo.isBlank()
                ? githubApiClient.fetchAttestedSbomForOwner(owner, normalizedDigest, imageRepository)
                : githubApiClient.fetchAttestedSbom(owner, repo, normalizedDigest, imageRepository);
        return ingestGithubAttestedSbom(
                tenant,
                owner,
                repo,
                imageRepository,
                normalizedDigest,
                imageTag,
                assetName,
                assetIdentifier,
                response
        );
    }

    private BomIngestionResultResponse ingestGithubAttestedSbom(
            Tenant tenant,
            String owner,
            String repo,
            String imageRepository,
            String normalizedDigest,
            String imageTag,
            String assetName,
            String assetIdentifier,
            GithubApiClient.GithubAttestedSbomResponse response
    ) throws IOException {
        byte[] content = response.payload();
        sbomFetchGuardService.ensurePayloadWithinLimit(content.length);

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("ingestionMode", "github-attestation");
        evidence.put("owner", owner);
        if (repo != null && !repo.isBlank()) {
            evidence.put("repo", repo);
        }
        evidence.put("imageRepository", imageRepository);
        evidence.put("imageTag", imageTag);
        evidence.put("subjectDigest", normalizedDigest);
        evidence.put("predicateType", response.predicateType());
        evidence.put("subjectName", response.subjectName());
        evidence.put("attestationCount", response.attestationCount());
        evidence.put("apiUrl", response.endpoint());
        evidence.put("statusCode", response.statusCode());
        evidence.put("fetchedAt", Instant.now());
        evidence.put("signatureVerified", false);
        evidence.put("verificationMode", "unverified-dsse-subject-match");

        SbomIngestionSourceMetadata metadata = new SbomIngestionSourceMetadata(
                "GITHUB_ATTESTATION",
                "github",
                imageRepository,
                response.endpoint(),
                response.statusCode(),
                response.contentType(),
                response.contentLength(),
                sbomUploadSupportService.toJson(evidence)
        );

        return bomIngestionOrchestrator.ingestGithubContainerImage(
                tenant,
                assetName,
                assetIdentifier,
                content,
                metadata,
                asset -> sbomUploadSupportService.applyContainerImageMetadata(
                        asset,
                        imageRepository,
                        imageTag,
                        normalizedDigest
                )
        );
    }

    private boolean shouldIncludeAllRepos(GithubSbomIngestionRequest request) {
        if (request.includeAllRepos() != null) {
            return request.includeAllRepos();
        }
        return request.repo() == null || request.repo().isBlank();
    }

    private String summarizeGhcrFailures(List<SbomIngestionService.GithubGhcrImageIngestionResult> results) {
        if (results == null || results.isEmpty()) {
            return null;
        }
        List<String> failures = results.stream()
                .filter(result -> "FAILURE".equalsIgnoreCase(result.status()))
                .map(result -> {
                    String repository = result.imageRepository() == null || result.imageRepository().isBlank()
                            ? result.assetIdentifier()
                            : result.imageRepository();
                    String message = result.message() == null || result.message().isBlank()
                            ? "Unknown error"
                            : result.message().trim();
                    return repository + ": " + message;
                })
                .toList();
        if (failures.isEmpty()) {
            return null;
        }
        int previewCount = Math.min(3, failures.size());
        String preview = String.join(" | ", failures.subList(0, previewCount));
        if (failures.size() == previewCount) {
            return preview;
        }
        return preview + " | +" + (failures.size() - previewCount) + " more failures";
    }

    private String defaultGithubAssetName(String owner, String repo) {
        return owner + "/" + repo;
    }

    private String defaultGithubAssetIdentifier(String owner, String repo) {
        return "github:" + owner.toLowerCase(Locale.ROOT) + "/" + repo.toLowerCase(Locale.ROOT);
    }

    private String resolveSingleGithubAssetName(String owner, String repo, String override) {
        if (override == null || override.isBlank()) {
            return defaultGithubAssetName(owner, repo);
        }
        return override.trim();
    }

    private String resolveSingleGithubAssetIdentifier(String owner, String repo, String override) {
        if (override == null || override.isBlank()) {
            return defaultGithubAssetIdentifier(owner, repo);
        }
        // D7: an override is normalized like every other application identifier.
        return ApplicationIdentifierNormalizer.normalize(override);
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private String selectPrimaryImageTag(List<String> tags) {
        if (tags == null || tags.isEmpty()) {
            return null;
        }
        for (String tag : tags) {
            String normalizedTag = normalize(tag);
            if (!normalizedTag.isBlank() && !"latest".equals(normalizedTag)) {
                return normalizedTag;
            }
        }
        String fallback = normalize(tags.get(0));
        return fallback.isBlank() ? null : fallback;
    }

    private String normalizeDigestToken(String value) {
        if (value == null || value.isBlank()) {
            return "";
        }
        String normalized = value.trim().toLowerCase(Locale.ROOT);
        if (!normalized.startsWith("sha256:")) {
            normalized = "sha256:" + normalized;
        }
        String hex = normalized.substring("sha256:".length());
        if (hex.length() != 64) {
            return "";
        }
        for (int i = 0; i < hex.length(); i++) {
            char ch = hex.charAt(i);
            boolean digit = ch >= '0' && ch <= '9';
            boolean lowerHex = ch >= 'a' && ch <= 'f';
            if (!digit && !lowerHex) {
                return "";
            }
        }
        return normalized;
    }

    private record DiscoveredGhcrImage(
            String imageRepository,
            String digest,
            String primaryTag
    ) {
        private DiscoveredGhcrImage mergeTags(List<String> tags) {
            if (primaryTag != null && !primaryTag.isBlank()) {
                return this;
            }
            if (tags == null || tags.isEmpty()) {
                return this;
            }
            for (String tag : tags) {
                if (tag != null && !tag.isBlank()) {
                    return new DiscoveredGhcrImage(imageRepository, digest, tag.trim());
                }
            }
            return this;
        }
    }
}
