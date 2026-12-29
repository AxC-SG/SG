package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.service.cbom.CryptoLibraryCatalogService;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The cryptographic library catalog (plan B5). Tenants read it as reference data that resolves no
 * tenant, like {@code /api/ai-frameworks}; it changes only with a release.
 */
@RestController
public class CryptoLibraryCatalogController {

    private final CryptoLibraryCatalogService catalog;

    public CryptoLibraryCatalogController(CryptoLibraryCatalogService catalog) {
        this.catalog = catalog;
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
}
