package com.prototype.vulnwatch.service.ownership.directory;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * The {@link DirectoryProviderClient} beans keyed by {@link DirectoryProviderClient#kind()}. Looked up lazily, because
 * the ServiceNow provider itself depends on the identity-source service that uses this registry. A kind with no bean
 * (Entra and Okta until their clients exist) is simply absent.
 */
@Component
public class DirectoryProviderRegistry {

    private final Supplier<Collection<DirectoryProviderClient>> providers;

    @Autowired
    public DirectoryProviderRegistry(ObjectProvider<DirectoryProviderClient> providers) {
        this.providers = () -> providers.orderedStream().toList();
    }

    public DirectoryProviderRegistry(List<DirectoryProviderClient> providers) {
        this.providers = () -> providers;
    }

    public Optional<DirectoryProviderClient> find(String kind) {
        return providers.get().stream().filter(p -> p.kind().equals(kind)).findFirst();
    }
}
