package com.prototype.vulnwatch.service.assetidentity;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tags;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Linking metrics per tenant and rule (asset dedup requirements §12.3), prefix {@code asset.linking.}. Gauges hold the
 * last evaluation's values; counters count manual decisions. Tags are the tenant ID and fixed words only.
 */
@Component
public class AssetLinkingMetrics {

    static final Set<String> RULES = Set.of(AssetLinkPlanner.H1, AssetLinkPlanner.H2, AssetLinkPlanner.H3, AssetLinkPlanner.H4,
            AssetLinkPlanner.H5, AssetLinkPlanner.H6, AssetLinkPlanner.I1, AssetLinkPlanner.R1);
    static final Set<String> REVIEW_KINDS = Set.of("CONFLICT", "SUGGESTION", "OVERSIZE", "SAME_SOURCE");
    static final Set<String> DECISIONS = Set.of("manual_link", "manual_unlink", "review_link", "review_keep_separate");

    private final MeterRegistry registry;
    private final Map<String, AtomicReference<Double>> gauges = new ConcurrentHashMap<>();

    @Autowired
    public AssetLinkingMetrics(ObjectProvider<MeterRegistry> registryProvider) {
        this.registry = registryProvider.getIfAvailable();
    }

    AssetLinkingMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    /** Records one evaluation: totals, stored edges per rule and open review items per kind. */
    public void recordEvaluation(UUID tenantId, AssetLinkingService.Summary summary, Map<String, Integer> edgesByRule,
                                 Map<String, Integer> reviewsByKind) {
        if (registry == null || tenantId == null || summary == null) return;
        String tenant = tenantId.toString();
        gauge("asset.linking.source.assets", Tags.of("tenant", tenant), summary.sourceAssets());
        gauge("asset.linking.canonical.assets", Tags.of("tenant", tenant), summary.canonicalAssets());
        gauge("asset.linking.duplicate.ratio", Tags.of("tenant", tenant), summary.duplicateRatio());
        for (String rule : RULES) {
            gauge("asset.linking.edges", Tags.of("tenant", tenant, "rule", rule), edgesByRule.getOrDefault(rule, 0));
        }
        for (String kind : REVIEW_KINDS) {
            gauge("asset.linking.reviews.open", Tags.of("tenant", tenant, "kind", kind), reviewsByKind.getOrDefault(kind, 0));
        }
    }

    public void recordDecision(UUID tenantId, String decision) {
        if (registry == null || tenantId == null || !DECISIONS.contains(decision)) return;
        registry.counter("asset.linking.decisions", Tags.of("tenant", tenantId.toString(), "decision", decision)).increment();
    }

    public void recordRatioAlert(UUID tenantId) {
        if (registry == null || tenantId == null) return;
        registry.counter("asset.linking.duplicate.ratio.alerts", Tags.of("tenant", tenantId.toString())).increment();
    }

    private void gauge(String name, Tags tags, double value) {
        String key = name + tags;
        AtomicReference<Double> holder = gauges.computeIfAbsent(key, k -> {
            AtomicReference<Double> created = new AtomicReference<>(0.0);
            Gauge.builder(name, created, AtomicReference::get).tags(tags).register(registry);
            return created;
        });
        holder.set(value);
    }
}
