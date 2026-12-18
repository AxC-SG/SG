package com.prototype.vulnwatch.service.vulningestion;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OsvApiClient;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvQueryResponse;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvVulnerability;
import com.prototype.vulnwatch.domain.AdvisoryEquivalenceEntity;
import com.prototype.vulnwatch.domain.OsvAdvisoryEntity;
import com.prototype.vulnwatch.domain.SoftwareIdentity;
import com.prototype.vulnwatch.repo.AdvisoryEquivalenceRepository;
import com.prototype.vulnwatch.repo.OsvAdvisoryRepository;
import com.prototype.vulnwatch.repo.SoftwareIdentityRepository;
import java.math.BigDecimal;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Slf4j
@RequiredArgsConstructor
public class OsvPlatformService {

  private final OsvApiClient osvApiClient;
  private final OsvAdvisoryRepository osvAdvisoryRepository;
  private final AdvisoryEquivalenceRepository equivalenceRepository;
  private final ObjectMapper objectMapper;

  @Autowired
  public OsvPlatformService(
      OsvApiClient osvApiClient,
      OsvAdvisoryRepository osvAdvisoryRepository,
      AdvisoryEquivalenceRepository equivalenceRepository,
      SoftwareIdentityRepository softwareIdentityRepository) {
    this.osvApiClient = osvApiClient;
    this.osvAdvisoryRepository = osvAdvisoryRepository;
    this.equivalenceRepository = equivalenceRepository;
    this.objectMapper = new ObjectMapper().findAndRegisterModules();
  }

  private com.prototype.vulnwatch.service.IntelligenceStagingService staging;
  private OsvObservationNormalizer normalizer;
  private FeedWatermarkService watermarks;
  static final String CORRELATION_WATERMARK = "osv:correlation";
  @Autowired void configureNormalizer(OsvObservationNormalizer normalizer, FeedWatermarkService watermarks) {
    this.normalizer = normalizer; this.watermarks = watermarks;
  }
  public record SyncResult(int fetched, int staged) {}
  public SyncResult syncDataset() {
    int[] count={0};
    Instant started = Instant.now();
    // Records modified since the last completed run (one day of overlap) are normalized; the first run normalizes all.
    Instant normalizeSince = watermarks == null ? null
        : watermarks.completedUntil(CORRELATION_WATERMARK).map(until -> until.minus(java.time.Duration.ofDays(1))).orElse(null);
    syncOsvAdvisories(value -> count[0]++, normalizeSince);
    if (watermarks != null) watermarks.complete(CORRELATION_WATERMARK, started);
    return new SyncResult(count[0], count[0]);
  }
  @Autowired void configureStaging(com.prototype.vulnwatch.service.IntelligenceStagingService staging) { this.staging=staging; }

  @Transactional
  public void syncOsvAdvisories() {
    syncOsvAdvisories(value -> {}, null);
  }

  private void syncOsvAdvisories(java.util.function.Consumer<OsvVulnerability> progress, Instant normalizeSince) {
    log.info("Starting OSV advisory sync");

    try {
      osvApiClient.streamDataset(vuln -> {
        String ecosystem = "UNKNOWN", packageName = vuln.getId();
        if (vuln.getAffected() != null) {
          for (var affected : vuln.getAffected()) {
            var pkg = affected.getPackage_info();
            if (pkg != null && pkg.getName() != null && pkg.getEcosystem() != null) {
              ecosystem = pkg.getEcosystem(); packageName = pkg.getName(); break;
            }
          }
        }
        // Keep every affected package and range in affectedRanges and osvData.
        saveOsvAdvisory(ecosystem, packageName, vuln, normalizeSince);
        progress.accept(vuln);
      });

      // Structured aliases are staged with each fetched record below.

      log.info("OSV advisory sync completed successfully");

    } catch (Exception e) {
      throw new IllegalStateException("OSV advisory sync failed; previous intelligence is retained", e);
    }
  }

  public void saveOsvAdvisory(String ecosystem, String packageName, OsvVulnerability vuln) {
    saveOsvAdvisory(ecosystem, packageName, vuln, null);
  }

  private void saveOsvAdvisory(String ecosystem, String packageName, OsvVulnerability vuln, Instant normalizeSince) {
    try {
      String severity = vuln.getDatabase_specific() == null ? "UNKNOWN" : vuln.getDatabase_specific().getSeverity();
      if ("MODERATE".equalsIgnoreCase(severity)) severity = "MEDIUM";
      var parsedCvss = OsvCvss.score(vuln.getSeverity());
      BigDecimal cvssScore = parsedCvss == null ? null : BigDecimal.valueOf(parsedCvss.value());
      if (parsedCvss != null) severity = parsedCvss.value() >= 9 ? "CRITICAL" : parsedCvss.value() >= 7 ? "HIGH" : parsedCvss.value() >= 4 ? "MEDIUM" : parsedCvss.value() > 0 ? "LOW" : "NONE";

      OsvAdvisoryEntity entity = OsvAdvisoryEntity.builder()
          .osvId(vuln.getId())
          .ecosystem(ecosystem)
          .packageName(packageName)
          .summary(vuln.getSummary() == null ? vuln.getId() : vuln.getSummary())
          .details(vuln.getDetails())
          .severity(severity)
          .cvssV3Score(cvssScore)
          .affectedRanges(objectMapper.writeValueAsString(vuln.getAffected() == null ? List.of() : vuln.getAffected()))
          .publishedAt(vuln.getPublished())
          .modifiedAt(vuln.getModified())
          .withdrawnAt(vuln.getWithdrawn())
          .references(objectMapper.writeValueAsString(vuln.getReferences()))
          .osvData(objectMapper.writeValueAsString(vuln))
          .source(determineSource(vuln))
          .syncedAt(Instant.now())
          .build();

      entity.setId(java.util.UUID.nameUUIDFromBytes(("sg-osv:"+vuln.getId()).getBytes(java.nio.charset.StandardCharsets.UTF_8)));
      entity.setCreatedAt(Instant.now());entity.setUpdatedAt(Instant.now());
      var row=com.prototype.vulnwatch.service.IntelligenceEntityCodec.row(entity);
      for(String field:List.of("affected_ranges","osv_data","reference_data")) {
          Object value=row.get(field);if(value instanceof String text) row.put(field,objectMapper.readTree(text));
      }
      staging.append("OSV",vuln.getId(),null,"osv",row,"VALID");
      if(vuln.getAliases()!=null) {
        var cves=vuln.getAliases().stream().filter(alias -> alias.matches("CVE-[0-9]{4}-[0-9]{4,}")).toList();
        var ghsas=vuln.getAliases().stream().filter(alias -> alias.startsWith("GHSA-")).toList();
        for(String cve:cves) {
          if(ghsas.isEmpty()) createEquivalence(cve,null,vuln.getId(),"structured_alias");
          else for(String ghsa:ghsas) createEquivalence(cve,ghsa,vuln.getId(),"structured_alias");
        }
      }
      if (normalizer != null && (normalizeSince == null || vuln.getModified() == null || !vuln.getModified().isBefore(normalizeSince))) {
        normalizer.stage(vuln);
      }
      log.debug("Saved OSV advisory: {}", vuln.getId());

    } catch (Exception e) {
      throw new IllegalStateException("OSV advisory persistence failed", e);
    }
  }

  private void createEquivalence(String cveId, String ghsaId, String osvId, String reason) {
    try {
      if (equivalenceRepository.existsByNvdCveIdAndGhsaIdAndOsvId(cveId, ghsaId, osvId)) {
        return;
      }

      AdvisoryEquivalenceEntity eq = AdvisoryEquivalenceEntity.builder()
          .nvdCveId(cveId)
          .ghsaId(ghsaId)
          .osvId(osvId)
          .equivalenceConfidence(new BigDecimal("0.95"))
          .equivalenceReason(reason)
          .discoveredAt(Instant.now())
          .build();

      eq.setId(java.util.UUID.nameUUIDFromBytes(("sg-equivalence:"+cveId+":"+ghsaId+":"+osvId).getBytes(java.nio.charset.StandardCharsets.UTF_8)));
      staging.append("EQUIVALENCE",osvId,null,"osv",com.prototype.vulnwatch.service.IntelligenceEntityCodec.row(eq),"VALID");
      log.debug("Created equivalence: {} -> {} -> {}", cveId, ghsaId, osvId);

    } catch (Exception e) {
      throw new IllegalStateException("Structured alias normalization failed",e);
    }
  }

  private String determineSource(OsvVulnerability vuln) {
    if (vuln.getAliases() != null) {
      for (String alias : vuln.getAliases()) {
        if (alias.startsWith("RUSTSEC")) return "rustsec";
        if (alias.startsWith("GHSA")) return "github";
      }
    }
    return "nvd";
  }

}
