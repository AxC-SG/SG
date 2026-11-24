package com.prototype.vulnwatch.client;

/**
 * Counts the throttling a directory run met (a 429, a 503 or a rate-limit back-off) and the seconds it was told to wait,
 * for the sync metrics. A run reads its pages on one thread, so the tally is per thread: {@link #begin()} starts one and
 * {@link #end()} returns it. Outside a run {@link #record(Long)} does nothing. Carries numbers only.
 */
public final class DirectoryThrottleTally {

    public record Totals(int throttles, long retryAfterSeconds) { }

    private static final ThreadLocal<long[]> CURRENT = new ThreadLocal<>();

    private DirectoryThrottleTally() { }

    public static void begin() {
        CURRENT.set(new long[2]);
    }

    /** Notes one throttled request and the delay (milliseconds) the provider asked for; null when it gave none. */
    public static void record(Long delayMs) {
        long[] tally = CURRENT.get();
        if (tally == null) return;
        tally[0]++;
        if (delayMs != null && delayMs > 0) tally[1] += Math.max(1L, delayMs / 1000L);
    }

    public static Totals end() {
        long[] tally = CURRENT.get();
        CURRENT.remove();
        return tally == null ? new Totals(0, 0) : new Totals((int) tally[0], tally[1]);
    }
}
