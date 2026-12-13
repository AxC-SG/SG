package com.prototype.vulnwatch.dto;

import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.BomType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public record BomFetchRequest(
        @NotNull BomType bomType,
        @NotNull AssetType assetType,
        @NotBlank String assetName,
        @NotBlank String assetIdentifier,
        @NotBlank String sourceUrl,
        String sourceLabel,
        String supplier,
        String authorizationHeader,
        java.util.UUID sourceId
) {
    public BomFetchRequest(BomType bomType,AssetType assetType,String assetName,String assetIdentifier,String sourceUrl,String sourceLabel,String supplier,String authorizationHeader) {
        this(bomType,assetType,assetName,assetIdentifier,sourceUrl,sourceLabel,supplier,authorizationHeader,null);
    }
}
