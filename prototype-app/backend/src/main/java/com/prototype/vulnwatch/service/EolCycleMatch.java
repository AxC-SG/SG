package com.prototype.vulnwatch.service;

import java.util.Collection;
import java.util.Comparator;
import java.util.Locale;
import java.util.Optional;

/**
 * Decides whether an installed version belongs to a release cycle. A cycle matches only up to a segment boundary, so
 * 10.4 is not cycle 1 and 1.20 is not cycle 1.2, while OpenSSL 1.1.1k is still cycle 1.1.1. The longest matching cycle
 * is the most specific one and wins. The Java and SQL forms must stay equivalent.
 */
final class EolCycleMatch {

    private EolCycleMatch() {
    }

    static boolean matches(String version, String cycle) {
        if (version == null || cycle == null || cycle.isBlank()) {
            return false;
        }
        String installed = version.trim().toLowerCase(Locale.ROOT).replaceFirst("^v(?=[0-9])", "");
        String prefix = cycle.trim().toLowerCase(Locale.ROOT);
        if (!installed.startsWith(prefix)) {
            return false;
        }
        if (installed.length() == prefix.length()) {
            return true;
        }
        char next = installed.charAt(prefix.length());
        return isDigit(prefix.charAt(prefix.length() - 1)) ? !isDigit(next) : !isDigit(next) && !(next >= 'a' && next <= 'z');
    }

    static Optional<String> best(String version, Collection<String> cycles) {
        return cycles.stream().filter(cycle -> matches(version, cycle)).max(Comparator.comparingInt(String::length));
    }

    /** SQL predicate; order by {@code length(cycle) DESC} to pick the most specific cycle. */
    static String sql(String version, String cycle) {
        String installed = "regexp_replace(lower(btrim(" + version + ")), '^v(?=[0-9])', '')";
        String prefix = "lower(btrim(" + cycle + "))";
        String next = "substr(" + installed + ", length(" + prefix + ") + 1, 1)";
        return "(" + prefix + " <> '' AND left(" + installed + ", length(" + prefix + ")) = " + prefix
                + " AND CASE WHEN right(" + prefix + ", 1) ~ '[0-9]' THEN " + next + " !~ '[0-9]'"
                + " ELSE " + next + " !~ '[a-z0-9]' END)";
    }

    private static boolean isDigit(char value) {
        return value >= '0' && value <= '9';
    }
}
