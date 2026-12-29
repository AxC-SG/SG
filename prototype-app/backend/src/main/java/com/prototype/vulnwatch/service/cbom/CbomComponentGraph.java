package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomRelationship;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** The components of one CBOM document and the declared component-to-component relationships between them. */
public final class CbomComponentGraph {

    public record Edge(UUID target, String type) { }

    public static final CbomComponentGraph EMPTY = new CbomComponentGraph(List.of(), Map.of());

    private final Map<UUID, CbomComponent> byId = new HashMap<>();
    private final Map<UUID, List<Edge>> edges;
    private final Set<UUID> hybridParts = new HashSet<>();
    private final Set<UUID> offered = new HashSet<>();

    public CbomComponentGraph(List<CbomComponent> components, Map<UUID, List<Edge>> edges) {
        for (CbomComponent component : components) if (component.getId() != null) byId.put(component.getId(), component);
        this.edges = edges;
        for (List<Edge> declared : edges.values()) for (Edge edge : declared) {
            if (CbomRelationshipExtractor.HYBRID_PART.equals(edge.type())) hybridParts.add(edge.target());
        }
    }

    /** Graph from stored relationships: COMPONENT → COMPONENT edges, plus which components a library merely offers. */
    public static CbomComponentGraph of(List<CbomComponent> components, List<CbomRelationship> relationships) {
        Map<UUID, List<Edge>> edges = new HashMap<>();
        Set<UUID> offered = new HashSet<>();
        for (CbomRelationship r : relationships) {
            if (CbomRelationshipExtractor.LIBRARY_CAPABILITY.equals(r.getRelationshipType())) offered.add(r.getTargetId());
            if (!"COMPONENT".equals(r.getSourceType()) || !"COMPONENT".equals(r.getTargetType())) continue;
            edges.computeIfAbsent(r.getSourceId(), k -> new ArrayList<>()).add(new Edge(r.getTargetId(), r.getRelationshipType()));
        }
        CbomComponentGraph graph = new CbomComponentGraph(components, edges);
        // The database returns relationships in any order. A finding about several algorithms names the first one, and
        // that name is part of its identity, so the order must not change between two checks of the same document.
        edges.values().forEach(declared -> declared.sort(Comparator
                .comparing((Edge edge) -> graph.byId.containsKey(edge.target()) ? sortKey(graph.byId.get(edge.target())) : "")
                .thenComparing(Edge::type)));
        graph.offered.addAll(offered);
        return graph;
    }

    private static String sortKey(CbomComponent component) {
        return component.getName() + "|" + component.getComponentFingerprint();
    }

    public List<Edge> edges(UUID source) {
        return source == null ? List.of() : edges.getOrDefault(source, List.of());
    }

    /** True when the document shows the component only as one half of a hybrid algorithm. */
    public boolean hybridPart(UUID id) {
        return id != null && hybridParts.contains(id);
    }

    /** True when the document shows the component only as something a library could provide, with no use of it. */
    public boolean offeredOnly(UUID id) {
        return id != null && offered.contains(id);
    }

    public CbomComponent component(UUID id) {
        return byId.get(id);
    }
}
