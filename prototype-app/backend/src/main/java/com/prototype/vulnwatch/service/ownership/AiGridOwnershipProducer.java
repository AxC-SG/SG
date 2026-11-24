package com.prototype.vulnwatch.service.ownership;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.security.tenantkey.TenantDataCipher;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.Domain;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * AI Grid ownership producer (Ownership Release 3, E3). After an assessment run resolved its owner states, this reads
 * only the provider owner tags that {@link com.prototype.vulnwatch.aisecurity.service.AiGridOwnershipService} reads
 * (owner, ownedby, team, applicationowner, businessowner; {@code owneremail} is never turned into a team) from the
 * artifacts the run observed and publishes one {@code AI_GRID} claim per artifact subject. Ownership rules and
 * CONFIRMED owners are not inputs. Values resolve only by exact team name or alias; unmapped values become encrypted
 * review items. A tag that disappears ends its claim only when the artifact was fully observed in the run.
 *
 * <p>Does nothing while AI_GRID is LEGACY or the source is paused. A run that proposes an anomalous number of changes
 * is held: nothing is written, a PRODUCER_ANOMALY review item is raised and the source pauses until an admin resolves
 * the item ({@link AiGridOwnershipSourceService}); the approval lets the next run apply once. Claims stay evidence until AI_GRID is
 * CANONICAL ({@link OwnershipResolutionService}). Idempotent per run and subject through the claim idempotency key.
 * Logs and metrics carry counts and the tenant ID only.
 */
@Component
public class AiGridOwnershipProducer {

    private static final Logger LOG = LoggerFactory.getLogger(AiGridOwnershipProducer.class);
    static final String ACTOR = "ai-grid-producer";
    static final String SOURCE_KIND = "AI_GRID";
    static final String PRODUCER_VERSION = "ai-grid-ownership-1";
    /** Preferred order, as {@code AiGridOwnershipService}; {@code owneremail} is read but never mapped to a team. */
    private static final List<String> TAG_KEYS = List.of("owner", "ownedby", "team", "applicationowner", "businessowner");
    private static final Duration DEFAULT_INTERVAL = Duration.ofHours(24);

    public record PublishResult(int claims, int unmapped, int ended) {
        static final PublishResult NONE = new PublishResult(0, 0, 0);
    }

    private enum Action { CREATE, REOBSERVE, CHANGE, UNMAPPED, END }

    private record Observed(UUID artifactId, UUID subjectId, String attributes, boolean fullyObserved, Instant observedAt,
                            Integer intervalMinutes) { }

    private record Tag(String key, String value) { }

    private record Planned(Action action, Observed artifact, Tag tag, UUID teamId, UUID existingClaimId, String sourceRef) { }

    private final JdbcTemplate jdbc;
    private final TeamNamespaceService teams;
    private final OwnershipClaimService claims;
    private final OwnershipReviewService reviews;
    private final OwnershipAuthorityService authority;
    private final AiGridOwnershipSourceService sources;
    private final TenantDataCipher cipher;
    private final ObjectMapper json;
    private final ObjectProvider<MeterRegistry> meters;
    private final boolean enabled;

    public AiGridOwnershipProducer(JdbcTemplate jdbc, TeamNamespaceService teams, OwnershipClaimService claims,
                                   OwnershipReviewService reviews, OwnershipAuthorityService authority,
                                   AiGridOwnershipSourceService sources, TenantDataCipher cipher,
                                   ObjectMapper json, ObjectProvider<MeterRegistry> meters,
                                   @Value("${app.ownership.ai-grid.producer-enabled:false}") boolean enabled) {
        this.jdbc = jdbc;
        this.teams = teams;
        this.claims = claims;
        this.reviews = reviews;
        this.authority = authority;
        this.sources = sources;
        this.cipher = cipher;
        this.json = json;
        this.meters = meters;
        this.enabled = enabled;
    }

    public boolean enabled() {
        return enabled;
    }

    /** Publishes the owner tags the run observed. Runs in the caller's tenant context and joins its transaction. */
    @Transactional
    public PublishResult publish(UUID runId) {
        UUID tenantId = TenantContext.getCurrentTenantId();
        if (tenantId == null) throw new IllegalStateException("AI Grid ownership publishing requires a tenant context");
        if (!authority.producersMayPublish(Domain.AI_GRID)) return PublishResult.NONE;
        if (claims.sourcePaused(SOURCE_KIND)) return PublishResult.NONE;

        List<Planned> plan = new ArrayList<>();
        for (Observed artifact : observed(runId)) {
            if (artifact.subjectId() == null) continue;
            planned(artifact).ifPresent(plan::add);
        }
        long changes = plan.stream().filter(p -> p.action() == Action.CHANGE || p.action() == Action.END).count();
        long creates = plan.stream().filter(p -> p.action() == Action.CREATE).count();
        long active = jdbc.queryForObject("SELECT count(*) FROM ownership_claim WHERE source_kind = ? AND status = 'ACTIVE'", Long.class, SOURCE_KIND);
        // An admin's approval lets exactly this run apply; it is consumed whether or not the run would have tripped.
        // The approval is bound to the held run: it applies only when this run proposes the same changes.
        String runDigest = AnomalyApprovalBinding.digest(plan.stream()
                .filter(p -> p.action() == Action.CREATE || p.action() == Action.CHANGE || p.action() == Action.END)
                .map(p -> p.action() + "|" + p.artifact().subjectId() + "|" + p.teamId() + "|" + p.existingClaimId()).toList());
        boolean approved = sources.consumeAnomalyApproval(runDigest);
        if (!approved && OwnershipSourcePolicy.anomalous(changes, creates, active, active == 0)) {
            reviews.raise("PRODUCER_ANOMALY", "PRODUCER_ANOMALY|" + SOURCE_KIND + "|AI_GRID", null, SOURCE_KIND,
                    Map.of("activeClaims", active, "wouldChangeOrEnd", changes, "wouldCreate", creates,
                            "minChanges", OwnershipSourcePolicy.ANOMALY_MIN_CHANGES,
                            "fraction", OwnershipSourcePolicy.ANOMALY_FRACTION,
                            "absoluteChanges", OwnershipSourcePolicy.ANOMALY_ABSOLUTE_CHANGES));
            count(tenantId, "rejected", changes + creates);
            sources.pauseForAnomaly(runDigest);
            LOG.warn("AI Grid ownership run held for tenant {}: changes={} creates={} active={}", tenantId, changes, creates, active);
            return PublishResult.NONE;
        }

        int created = 0;
        int superseded = 0;
        int unmapped = 0;
        List<UUID> reobserve = new ArrayList<>();
        List<UUID> end = new ArrayList<>();
        for (Planned p : plan) {
            Instant observedAt = p.artifact().observedAt();
            Duration interval = interval(p.artifact().intervalMinutes());
            Instant staleAfter = OwnershipSourcePolicy.staleAfter(observedAt, interval);
            Instant expiresAt = OwnershipSourcePolicy.expiresAt(observedAt, interval);
            switch (p.action()) {
                case CREATE, CHANGE -> {
                    claims.recordClaim(new ClaimRequest(p.artifact().subjectId(), p.teamId(), null, SOURCE_KIND, SOURCE_KIND, null,
                            p.sourceRef(), runId + ":" + p.teamId(), PRODUCER_VERSION, observedAt, staleAfter, expiresAt, null, ACTOR));
                    if (p.action() == Action.CREATE) created++; else superseded++;
                }
                case REOBSERVE -> {
                    claims.reobserve(List.of(p.existingClaimId()), observedAt, staleAfter, expiresAt);
                    reobserve.add(p.existingClaimId());
                }
                case UNMAPPED -> {
                    unmapped(p);
                    unmapped++;
                }
                case END -> end.add(p.existingClaimId());
            }
        }
        int ended = claims.endAbsent(end, ACTOR);
        count(tenantId, "created", created);
        count(tenantId, "superseded", superseded);
        count(tenantId, "expired", ended);
        count(tenantId, "unmapped", unmapped);
        LOG.info("AI Grid ownership published for tenant {}: created={} superseded={} reobserved={} unmapped={} ended={}",
                tenantId, created, superseded, reobserve.size(), unmapped, ended);
        return new PublishResult(created + superseded, unmapped, ended);
    }

    private List<Observed> observed(UUID runId) {
        return jdbc.query("""
                SELECT a.id, a.ownership_subject_id, a.attributes_json::text,
                       (a.attributes_json IS NOT NULL AND a.attributes_json <> '{}'::jsonb) AS fully_observed,
                       max(s.observed_at) AS observed_at,
                       max(COALESCE((SELECT z.interval_minutes FROM azure_discovery_configs z WHERE z.id = cc.source_config_id),
                                    (SELECT w.interval_minutes FROM aws_discovery_configs w WHERE w.id = cc.source_config_id))) AS interval_minutes
                  FROM ai_security_artifacts a
                  JOIN ai_security_artifact_sources s ON s.artifact_id = a.id AND s.run_id = ?
                  LEFT JOIN ai_security_connector_configs cc ON cc.id = s.connector_config_id
                 WHERE a.active = true
                 GROUP BY a.id
                 ORDER BY a.id
                """, (rs, n) -> new Observed(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3), rs.getBoolean(4),
                rs.getTimestamp(5).toInstant(), (Integer) rs.getObject(6)), runId);
    }

    private java.util.Optional<Planned> planned(Observed artifact) {
        String ref = "ai-grid:artifact:" + artifact.artifactId() + ":tag";
        List<Map<String, Object>> existing = jdbc.queryForList(
                "SELECT id, team_id FROM ownership_claim WHERE source_kind = ? AND source_ref = ? AND status = 'ACTIVE'", SOURCE_KIND, ref);
        UUID existingId = existing.isEmpty() ? null : (UUID) existing.get(0).get("id");
        UUID existingTeam = existing.isEmpty() ? null : (UUID) existing.get(0).get("team_id");
        Tag tag = tag(artifact.attributes());
        if (tag == null) {
            // Only a fully observed artifact reporting no usable tag is an authoritative absence.
            if (existingId == null || !artifact.fullyObserved()) return java.util.Optional.empty();
            return java.util.Optional.of(new Planned(Action.END, artifact, null, null, existingId, ref));
        }
        java.util.Optional<UUID> team = CloudOwnershipProducer.acceptable(tag.value()) ? teams.resolve(tag.value()) : java.util.Optional.empty();
        if (team.isEmpty()) return java.util.Optional.of(new Planned(Action.UNMAPPED, artifact, tag, null, existingId, ref));
        if (existingId == null) return java.util.Optional.of(new Planned(Action.CREATE, artifact, tag, team.get(), null, ref));
        if (existingTeam.equals(team.get())) return java.util.Optional.of(new Planned(Action.REOBSERVE, artifact, tag, team.get(), existingId, ref));
        return java.util.Optional.of(new Planned(Action.CHANGE, artifact, tag, team.get(), existingId, ref));
    }

    private Tag tag(String attributes) {
        try {
            JsonNode tags = json.readTree(attributes == null ? "{}" : attributes).path("tags");
            if (!tags.isObject()) return null;
            Map<String, JsonNode> normalized = new LinkedHashMap<>();
            tags.fields().forEachRemaining(f -> normalized.putIfAbsent(f.getKey().replaceAll("[^A-Za-z0-9]", "").toLowerCase(Locale.ROOT), f.getValue()));
            for (String key : TAG_KEYS) {
                JsonNode value = normalized.get(key);
                if (value == null) continue;
                String text = value.asText("").trim();
                if (!text.isBlank()) return new Tag(key, text);
            }
            return null;
        } catch (Exception malformed) {
            return null;
        }
    }

    private static Duration interval(Integer minutes) {
        if (minutes == null) return DEFAULT_INTERVAL;
        try {
            return OwnershipSourcePolicy.requireValidInterval(Duration.ofMinutes(minutes));
        } catch (IllegalArgumentException invalid) {
            return DEFAULT_INTERVAL;
        }
    }

    /** An unmapped value never becomes a claim; the value is stored only as tenant ciphertext. */
    private void unmapped(Planned p) {
        UUID tenant = TenantContext.getCurrentTenantId();
        String value = p.tag().value().strip();
        String normalized = value.toLowerCase(Locale.ROOT);
        String dedupe = "UNMAPPED_VALUE|" + SOURCE_KIND + "|" + p.tag().key() + "|";
        String encrypted = null;
        byte[] index = null;
        if (cipher.readiness(tenant).ready()) {
            encrypted = cipher.encrypt(tenant, "ownership.unresolved_value", value);
            index = cipher.blindIndex(tenant, "ownership.unresolved_value", normalized);
            dedupe += HexFormat.of().formatHex(index);
        } else {
            dedupe += Integer.toHexString(normalized.hashCode()) + "|" + p.sourceRef();
        }
        reviews.raiseWithValue("UNMAPPED_VALUE", dedupe, p.artifact().subjectId(), SOURCE_KIND, encrypted, index,
                Map.of("field", "tag:" + p.tag().key(), "priorityClass", SOURCE_KIND));
    }

    private void count(UUID tenantId, String name, double amount) {
        if (amount <= 0) return;
        MeterRegistry registry = meters.getIfAvailable();
        if (registry != null) registry.counter("ownership.ai_grid.claims." + name, "tenant", tenantId.toString()).increment(amount);
    }
}
