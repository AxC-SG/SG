package com.prototype.vulnwatch.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Maintenance signals of one package version, from stored public package metadata. They are not an end-of-life
 * statement: only endoflife.date data sets EOL. Every signal that holds is listed, most serious first.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record PackageLifecycle(
        List<Signal> signals,
        String deprecationMessage,
        String repository,
        // Date of the repository scan behind ARCHIVED, which can be much older than checkedAt.
        String repositoryCheckedAt,
        String latestVersion,
        // Newest release date known for the package, not the installed version's date.
        String latestReleaseDate,
        String checkedAt,
        // True when the component's own source is not confirmed and this is the public package with the same name and version.
        Boolean matchedByVersion
) {
    public enum Signal { DEPRECATED, ARCHIVED, NO_RECENT_RELEASE, OUTDATED }

    private static final int RECENT_RELEASE_YEARS = 2;
    private static final Pattern VERSION = Pattern.compile("[vV]?(\\d{1,9})(?:\\.\\d+)*([-+].*|[A-Za-z].*)?");

    /** Stored metadata of one package version. Null where the provider did not report it. */
    public record Evidence(String installedVersion, String installedPublishedAt, boolean deprecated, String deprecatedReason,
            String repository, boolean repositoryArchived, String repositoryCheckedAt,
            String latestVersion, String latestPublishedAt, Instant checkedAt) { }

    public static PackageLifecycle of(Evidence evidence, LocalDate today) {
        List<Signal> signals = new ArrayList<>();
        if (evidence.deprecated()) signals.add(Signal.DEPRECATED);
        if (evidence.repositoryArchived()) signals.add(Signal.ARCHIVED);
        LocalDate released = date(evidence.latestPublishedAt());
        LocalDate installedReleased = date(evidence.installedPublishedAt());
        // The provider's default version can be older than the installed one, for example on a separate release line.
        if (released != null && installedReleased != null && installedReleased.isAfter(released)) released = installedReleased;
        if (released != null && released.isBefore(today.minusYears(RECENT_RELEASE_YEARS))) signals.add(Signal.NO_RECENT_RELEASE);
        if (behindLatestMajor(evidence.installedVersion(), evidence.latestVersion())) signals.add(Signal.OUTDATED);
        String message = evidence.deprecatedReason();
        return new PackageLifecycle(
                List.copyOf(signals),
                evidence.deprecated() && message != null && !message.isBlank() ? message.strip() : null,
                evidence.repositoryArchived() ? evidence.repository() : null,
                evidence.repositoryArchived() ? text(date(evidence.repositoryCheckedAt())) : null,
                evidence.latestVersion(),
                text(released),
                evidence.checkedAt() == null ? null : text(evidence.checkedAt().atZone(ZoneOffset.UTC).toLocalDate()),
                null);
    }

    public PackageLifecycle asVersionMatch() {
        return new PackageLifecycle(signals, deprecationMessage, repository, repositoryCheckedAt, latestVersion, latestReleaseDate, checkedAt, true);
    }

    /** A version that cannot be read, or a latest version that is itself a prerelease, says nothing. */
    static boolean behindLatestMajor(String installed, String latest) {
        if (installed == null || latest == null) return false;
        Matcher current = VERSION.matcher(installed.strip());
        Matcher newest = VERSION.matcher(latest.strip());
        if (!current.matches() || !newest.matches()) return false;
        boolean latestIsPrerelease = newest.group(2) != null && !newest.group(2).startsWith("+");
        return !latestIsPrerelease && Integer.parseInt(current.group(1)) < Integer.parseInt(newest.group(1));
    }

    private static LocalDate date(String value) {
        if (value == null || value.length() < 10) return null;
        try {
            return LocalDate.parse(value.substring(0, 10));
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    private static String text(LocalDate value) {
        return value == null ? null : value.toString();
    }
}
