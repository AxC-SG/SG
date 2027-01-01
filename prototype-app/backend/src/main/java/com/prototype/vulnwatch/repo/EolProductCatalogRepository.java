package com.prototype.vulnwatch.repo;

import com.prototype.vulnwatch.domain.EolProductCatalog;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface EolProductCatalogRepository extends JpaRepository<EolProductCatalog, Long> {

    Optional<EolProductCatalog> findBySlug(String slug);

    boolean existsBySlug(String slug);

    @Query("select e.slug from EolProductCatalog e")
    List<String> findAllSlugs();

    /** Text-search fallback: slug or displayName contains the given term (case-insensitive). */
    List<EolProductCatalog> findTop5BySlugContainingIgnoreCaseOrDisplayNameContainingIgnoreCase(
            String slugFragment, String displayNameFragment);
}
