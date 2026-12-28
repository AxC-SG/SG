package com.prototype.vulnwatch.domain;

/**
 * CycloneDX cryptographic asset kinds, plus LIBRARY for a crypto library that provides them.
 * Anything else is a validation issue, not an asset type.
 */
public enum CbomAssetType {
    ALGORITHM,
    CERTIFICATE,
    PROTOCOL,
    RELATED_CRYPTO_MATERIAL,
    LIBRARY,
    /** Read-only compatibility for historical inventory; new imports still reject unsupported types. */
    UNKNOWN
}
