package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomAssetType;
import java.time.LocalDate;
import java.util.List;

/**
 * One CycloneDX component as read from a CBOM, with spec field names only.
 *
 * <p>{@code keySize} is the related-crypto-material {@code size}. {@code cipherSuitesJson} is the
 * protocol's cipher-suite list as JSON, with the TLS groups and signature schemes of each suite;
 * {@code ikev2TransformTypesJson} holds its IKEv2 transforms. {@code algorithmRefBomRef} points at the referenced
 * algorithm component, resolved to an entity after ingestion.
 */
public record CbomParsedComponent(
        String bomRef,
        String componentFingerprint,
        String name,
        String description,
        CbomAssetType assetType,
        String componentType,
        String primitive,
        String parameterSetIdentifier,
        Integer keySize,
        String curve,
        String mode,
        String padding,
        String oid,
        List<String> cryptoFunctions,
        Integer classicalSecurityLevel,
        Integer nistQuantumSecurityLevel,
        String algorithmFamily,
        String protocolVersion,
        String cipherSuitesJson,
        String state,
        String format,
        String storageLocation,
        String transmission,
        String sensitivity,
        String usedIn,
        LocalDate notBefore,
        LocalDate notAfter,
        String issuer,
        String subject,
        String certificateFormat,
        String algorithmRefBomRef,
        String libraryPurl,
        String libraryVersion,
        String executionEnvironment,
        String implementationPlatform,
        List<String> certificationLevels,
        String materialId,
        String serialNumber,
        String sourceLocations,
        String ikev2TransformTypesJson
) {
    public CbomParsedComponent {
        cryptoFunctions = cryptoFunctions == null ? List.of() : List.copyOf(cryptoFunctions);
        certificationLevels = certificationLevels == null ? List.of() : List.copyOf(certificationLevels);
    }
}
