package com.prototype.vulnwatch.support;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.engine.UniqueId;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;

/**
 * Drops test databases between top-level test classes, so a full run needs disk space for a few databases instead of one
 * per class. Registered through {@code META-INF/services}.
 */
public final class LocalPostgresTestDatabaseCleanup implements TestExecutionListener {

    private final Set<UniqueId> running = ConcurrentHashMap.newKeySet();

    @Override
    public void executionStarted(TestIdentifier test) {
        if (isTopLevelClass(test)) {
            running.add(test.getUniqueIdObject());
        }
    }

    @Override
    public void executionFinished(TestIdentifier test, TestExecutionResult result) {
        if (isTopLevelClass(test) && running.remove(test.getUniqueIdObject()) && running.isEmpty()) {
            LocalPostgresTestDatabase.dropUnused();
        }
    }

    /** The engine is the first segment of the unique ID and a top-level class the second. */
    private static boolean isTopLevelClass(TestIdentifier test) {
        return test.getUniqueIdObject().getSegments().size() == 2;
    }
}
