package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * The cryptographic library catalog (plan B5). Tenants read it as reference data that resolves no
 * tenant, like {@code /api/ai-frameworks}; only the platform owner changes it.
 */
@RestController
public class CryptoLibraryCatalogController {

    private final CryptoLibraryCatalogService catalog;
    private final AuditEventService audit;

    public CryptoLibraryCatalogController(CryptoLibraryCatalogService catalog, AuditEventService audit) {
        this.catalog = catalog;
        this.audit = audit;
    }

    @GetMapping("/api/crypto-library-catalog")
    @PreAuthorize("hasAnyRole('PLATFORM_OWNER','TENANT_ADMIN','INVENTORY_ADMIN','SECURITY_ANALYST','READ_ONLY_AUDITOR')")
    public List<CryptoLibraryCatalogService.Entry> read() {
        return catalog.catalog();
    }

    @GetMapping("/api/platform/crypto-library-catalog")
    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    public List<CryptoLibraryCatalogService.Entry> platformRead() {
        return catalog.catalog();
    }

    @PutMapping("/api/platform/crypto-library-catalog")
    @PreAuthorize("hasRole('PLATFORM_OWNER')")
    public List<CryptoLibraryCatalogService.Entry> replace(@RequestBody List<CryptoLibraryCatalogService.Entry> entries) {
        List<CryptoLibraryCatalogService.Entry> saved = catalog.replace(entries == null ? List.of() : entries);
        audit.record("platform.crypto_library_catalog.replaced", "platform", "crypto-library-catalog",
                "{\"entries\":" + saved.size() + "}");
        return saved;
    }
}
