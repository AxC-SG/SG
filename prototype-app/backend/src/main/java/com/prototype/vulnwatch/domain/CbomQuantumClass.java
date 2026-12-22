package com.prototype.vulnwatch.domain;

/** Post-quantum readiness class of one cryptographic asset (stored in cbom_components.quantum_class). */
public enum CbomQuantumClass {
    /** Broken or deprecated today, whatever quantum computers do (MD5, SHA-1, DES, RSA-1024). */
    CLASSICALLY_WEAK,
    /** Classical public-key cryptography that Shor's algorithm breaks (RSA, ECDH, ECDSA, EdDSA, DH). */
    QUANTUM_VULNERABLE,
    /** A hybrid scheme: a classical and a post-quantum algorithm combined (X25519MLKEM768). */
    HYBRID,
    /** A post-quantum algorithm (ML-KEM, ML-DSA, SLH-DSA). */
    PQC,
    /** Symmetric cryptography, hashes, MACs and KDFs that quantum computers do not meaningfully weaken. */
    QUANTUM_SAFE_SYMMETRIC,
    /** The CBOM does not declare enough to decide. Nothing is guessed. */
    UNKNOWN;

    /** Lower is worse. Used when an asset takes the worst class of the algorithms it uses. */
    public int rank() {
        return ordinal();
    }
}
