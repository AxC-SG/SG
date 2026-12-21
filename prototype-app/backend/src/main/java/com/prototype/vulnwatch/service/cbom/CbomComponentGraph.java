package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomRelationship;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** The components of one CBOM document and the declared component-to-component relationships between them. */
public final class CbomComponentGraph {

    public record Edge(UUID target, String type) { }

    public static final CbomComponentGraph EMPTY = new CbomComponentGraph(List.of(), Map.of());

    private final Map<UUID, CbomComponent> byId = new HashMap<>();
    private final Map<UUID, List<Edge>> edges;

    public CbomComponentGraph(List<CbomComponent> components, Map<UUID, List<Edge>> edges) {
        for (CbomComponent component : components) if (component.getId() != null) byId.put(component.getId(), component);
        this.edges = edges;
    }

    /** Graph from stored relationships; only COMPONENT → COMPONENT edges are kept. */
    public static CbomComponentGraph of(List<CbomComponent> components, List<CbomRelationship> relationships) {
        Map<UUID, List<Edge>> edges = new HashMap<>();
        for (CbomRelationship r : relationships) {
            if (!"COMPONENT".equals(r.getSourceType()) || !"COMPONENT".equals(r.getTargetType())) continue;
            edges.computeIfAbsent(r.getSourceId(), k -> new ArrayList<>()).add(new Edge(r.getTargetId(), r.getRelationshipType()));
        }
        return new CbomComponentGraph(components, edges);
    }

    public List<Edge> edges(UUID source) {
        return source == null ? List.of() : edges.getOrDefault(source, List.of());
    }

    public CbomComponent component(UUID id) {
        return byId.get(id);
    }
}
