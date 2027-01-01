package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.EolProductCatalog;
import com.prototype.vulnwatch.domain.SoftwareEolMapping;
import com.prototype.vulnwatch.domain.SoftwareIdentity;
import com.prototype.vulnwatch.dto.EolSlugSuggestionDto;
import com.prototype.vulnwatch.repo.EolProductCatalogRepository;
import com.prototype.vulnwatch.repo.SoftwareEolMappingRepository;
import com.prototype.vulnwatch.repo.SoftwareIdentityRepository;
import com.prototype.vulnwatch.util.SoftwareIdentityKey;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Resolves software identities to endoflife.date products. {@link EolCatalogIndex} holds the matching rules: exact
 * package identity, CPE, or vendor and product together. Confirmed manual mappings are never changed; automatic
 * mappings that no longer resolve are removed.
 */
@Service
public class EolSlugResolverService {

    private static final Logger LOG = LoggerFactory.getLogger(EolSlugResolverService.class);

    private static final int IDENTITY_PAGE_SIZE = 500;

    private final SoftwareIdentityRepository softwareIdentityRepository;
    private final EolProductCatalogRepository eolProductCatalogRepository;
    private final SoftwareEolMappingRepository softwareEolMappingRepository;

    public EolSlugResolverService(
            SoftwareIdentityRepository softwareIdentityRepository,
            EolProductCatalogRepository eolProductCatalogRepository,
            SoftwareEolMappingRepository softwareEolMappingRepository) {
        this.softwareIdentityRepository = softwareIdentityRepository;
        this.eolProductCatalogRepository = eolProductCatalogRepository;
        this.softwareEolMappingRepository = softwareEolMappingRepository;
    }

    /** Resolves every identity and returns how many mapping keys resolved automatically. */
    @Transactional
    public int resolveAll() {
        EolCatalogIndex index = new EolCatalogIndex(eolProductCatalogRepository.findAll());

        // Identities can share a key, so matches are collected per key before anything is written.
        Map<String, KeyMatches> matchesByKey = new HashMap<>();
        Pageable pageable = PageRequest.of(0, IDENTITY_PAGE_SIZE, Sort.by("id"));
        Page<SoftwareIdentity> page;
        do {
            page = softwareIdentityRepository.findAll(pageable);
            for (SoftwareIdentity identity : page.getContent()) {
                String key = keyOf(identity);
                if (key.isBlank()) continue;
                matchesByKey.computeIfAbsent(key, ignored -> new KeyMatches()).add(identity.getId(), index.match(identity));
            }
            pageable = page.nextPageable();
        } while (page.hasNext());

        Map<String, SoftwareEolMapping> existingMappings = new HashMap<>();
        softwareEolMappingRepository.findAll().forEach(m -> existingMappings.put(m.getNormalizedKey(), m));

        List<SoftwareEolMapping> toSave = new ArrayList<>();
        for (Map.Entry<String, KeyMatches> entry : matchesByKey.entrySet()) {
            KeyMatches matches = entry.getValue();
            if (!matches.isUsable()) continue;
            SoftwareEolMapping existing = existingMappings.get(entry.getKey());
            if (existing != null && existing.isConfirmed()) continue; // never overwrite confirmed manual mappings
            existingMappings.remove(entry.getKey());

            SoftwareEolMapping mapping = existing != null ? existing : new SoftwareEolMapping();
            mapping.setNormalizedKey(entry.getKey());
            mapping.setSoftwareIdentityId(matches.identityId());
            mapping.setEolSlug(matches.match.slug());
            mapping.setMatchConfidence(matches.match.confidence());
            mapping.setMatchMethod(matches.match.method());
            mapping.touch();
            toSave.add(mapping);
        }

        List<SoftwareEolMapping> stale = existingMappings.values().stream().filter(m -> !m.isConfirmed()).toList();
        if (index.hasIdentifiers()) {
            softwareEolMappingRepository.deleteAllInBatch(stale);
        } else if (!stale.isEmpty()) {
            LOG.warn("EOL catalog has no identifiers yet; keeping {} unmatched mappings until it is refreshed", stale.size());
        }
        softwareEolMappingRepository.saveAll(toSave);

        LOG.info("EOL slug resolution complete — resolved {} keys, {} stale", toSave.size(), stale.size());
        return toSave.size();
    }

    /** What the identities behind one mapping key resolved to. */
    private static final class KeyMatches {
        private SlugMatch match;
        private UUID matchedIdentity;
        private int identities;
        private int matched;
        private boolean conflict;

        void add(UUID identityId, SlugMatch candidate) {
            identities++;
            if (candidate == null) return;
            matched++;
            conflict |= match != null && !match.slug().equals(candidate.slug());
            if (match == null) {
                match = candidate;
                matchedIdentity = identityId;
            }
        }

        /** One identity can be linked directly, all of them through the shared key; anything else is ambiguous. */
        boolean isUsable() {
            return match != null && !conflict && (matched == 1 || matched == identities);
        }

        UUID identityId() {
            return matched == 1 ? matchedIdentity : null;
        }
    }

    /**
     * Candidate products for a mapping key: the automatic match if there is one, otherwise up to five products whose
     * slug or name contains the software's name, for an analyst to choose from.
     */
    public List<SlugMatch> resolveCandidates(String normalizedKey) {
        SoftwareIdentity identity = findIdentity(normalizedKey);
        if (identity == null) return List.of();

        SlugMatch match = new EolCatalogIndex(eolProductCatalogRepository.findAll()).match(identity);
        if (match != null) return List.of(match);

        String name = identity.getProduct();
        if (name == null || name.isBlank()) {
            String key = identity.getCanonicalKey() == null ? "" : identity.getCanonicalKey();
            name = key.substring(key.lastIndexOf(':') + 1);
        }
        if (name.isBlank()) return List.of();
        String term = name.trim().toLowerCase(Locale.ROOT);
        return eolProductCatalogRepository
                .findTop5BySlugContainingIgnoreCaseOrDisplayNameContainingIgnoreCase(term, term).stream()
                .map(product -> new SlugMatch(product.getSlug(), "LOW", "TEXT_SEARCH"))
                .toList();
    }

    private SoftwareIdentity findIdentity(String normalizedKey) {
        if (normalizedKey == null || normalizedKey.isBlank()) return null;
        String key = normalizedKey.trim().toLowerCase(Locale.ROOT);
        SoftwareIdentity mapped = softwareEolMappingRepository.findByNormalizedKey(key)
                .map(SoftwareEolMapping::getSoftwareIdentityId)
                .flatMap(softwareIdentityRepository::findById)
                .orElse(null);
        if (mapped != null) return mapped;
        if (key.startsWith("pkg:")) {
            return softwareIdentityRepository.findByCanonicalKey(key).orElse(null);
        }
        String[] parts = key.split("::", 2);
        SoftwareIdentity described = new SoftwareIdentity();
        described.setVendor(parts[0]);
        described.setProduct(parts.length > 1 ? parts[1] : "");
        return described;
    }

    public List<EolSlugSuggestionDto> resolveSuggestions(String normalizedKey) {
        return resolveCandidates(normalizedKey).stream()
                .map(match -> {
                    String displayName = eolProductCatalogRepository.findBySlug(match.slug())
                            .map(catalog -> {
                                String catalogDisplayName = catalog.getDisplayName();
                                return catalogDisplayName != null && !catalogDisplayName.isBlank()
                                        ? catalogDisplayName
                                        : catalog.getSlug();
                            })
                            .orElse(match.slug());
                    return new EolSlugSuggestionDto(match.slug(), displayName, match.confidence(), match.method());
                })
                .limit(5)
                .toList();
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static String keyOf(SoftwareIdentity identity) {
        return SoftwareIdentityKey.of(identity.getVendor(), identity.getProduct(), identity.getCanonicalKey());
    }

    public record SlugMatch(String slug, String confidence, String method) {}
}
