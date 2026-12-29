package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.BomIngestionRecord;
import com.prototype.vulnwatch.domain.BomStatus;
import com.prototype.vulnwatch.domain.BomType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.BomIngestionRecordRepository;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.util.BomInputLimits;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Reads the original file of an active CBOM again, for details an older reader version discarded.
 *
 * <p>Pushing an identical file changes nothing, so this is the explicit way to get them. The file must be byte-identical
 * to the one ingested: its SHA-256 picks the document. The document keeps its identity and ingestion time, its assets
 * keep their ids, findings and reviews, and the reader version and time are recorded beside them. A document the current
 * reader already read is left alone, so a repeat or a retry after a failure is safe.
 */
@Service
public class CbomRereadService {

    public enum Outcome { REREAD, ALREADY_CURRENT }

    public record Result(UUID bomId, Outcome outcome, int componentCount, int extractorVersion) { }

    private final BomIngestionRecordRepository boms;
    private final AssetRepository assets;
    private final CbomIngestionService ingestion;
    private final AuditEventService audit;

    public CbomRereadService(BomIngestionRecordRepository boms, AssetRepository assets, CbomIngestionService ingestion,
                             AuditEventService audit) {
        this.boms = boms;
        this.assets = assets;
        this.ingestion = ingestion;
        this.audit = audit;
    }

    @Transactional(rollbackFor = Exception.class)
    public Result reread(Tenant tenant, UUID assetId, byte[] content) throws IOException {
        if (content == null || content.length == 0) throw new IllegalArgumentException("Send the original CBOM file.");
        if (content.length > BomInputLimits.MAX_BOM_BYTES) {
            throw new ResponseStatusException(HttpStatus.CONTENT_TOO_LARGE, "The CBOM exceeds the 50 MB limit.");
        }
        Asset asset = assets.findById(assetId).filter(found -> found.getTenant().getId().equals(tenant.getId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Application not found."));
        String checksum = sha256(content);
        // The row lock makes concurrent re-reads of one document wait, and the second then finds it current.
        List<BomIngestionRecord> matches = boms.lockAssetRecords(assetId).stream()
                .filter(bom -> bom.getTenant().getId().equals(tenant.getId()) && bom.getBomType() == BomType.CBOM
                        && bom.getStatus() == BomStatus.ACTIVE && checksum.equalsIgnoreCase(bom.getChecksumSha256())).toList();
        if (matches.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "This file is not the original of any active CBOM of this application. Upload it as a new CBOM instead.");
        }
        Result result = null;
        for (BomIngestionRecord bom : matches) {
            Integer version = bom.getCbomExtractorVersion();
            if (version != null && version >= CbomIngestionService.EXTRACTOR_VERSION) {
                if (result == null) result = new Result(bom.getId(), Outcome.ALREADY_CURRENT, bom.getComponentCount(), version);
                continue;
            }
            int components = ingestion.ingestPrepared(tenant, asset, bom, ingestion.prepare(content)).componentCount();
            bom.setComponentCount(components);
            boms.save(bom);
            audit.record("cbom.document.reread", "bom", bom.getId().toString(), "{\"checksumSha256\":\"" + checksum
                    + "\",\"previousExtractorVersion\":" + version + ",\"extractorVersion\":" + CbomIngestionService.EXTRACTOR_VERSION + "}");
            result = new Result(bom.getId(), Outcome.REREAD, components, CbomIngestionService.EXTRACTOR_VERSION);
        }
        return result;
    }

    private static String sha256(byte[] content) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException("SHA-256 is unavailable", missing);
        }
    }
}
