package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.Tenant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * PQC policy profiles (plan B6): the platform catalog ({@code platform.pqc_policy_profiles}) and each
 * tenant's selection with tighten-only overrides ({@code cbom_policy_selection}).
 *
 * <p>A tenant with no selection follows {@link #DEFAULT_PROFILE}. Overrides may only make a profile
 * stricter: earlier dates, a larger minimum key size or a shorter secrecy threshold. Anything looser
 * is rejected with every problem named.
 */
@Service
public class PqcPolicyProfileService {

    public static final String DEFAULT_PROFILE = "NIST-IR-8547";
    private static final TypeReference<Map<String, Map<String, String>>> DEADLINES = new TypeReference<>() { };

    public record Deadline(LocalDate deprecateAfter, LocalDate disallowAfter) { }

    public record Profile(String id, String name, int version, String citationUrl, String description,
                          Map<CbomCryptoFunctionClass, Deadline> deadlines, int minimumClassicalBits,
                          int hndlSecrecyYears, boolean custom) { }

    /** Tighten-only overrides. Every field is optional; null keeps the profile's value. */
    public record Overrides(Map<CbomCryptoFunctionClass, Deadline> deadlines, Integer minimumClassicalBits,
                            Integer hndlSecrecyYears) {
        public static final Overrides NONE = new Overrides(Map.of(), null, null);

        public Overrides {
            deadlines = deadlines == null ? Map.of() : Map.copyOf(deadlines);
        }
    }

    /** The tenant's selection, and the profile with its overrides applied. */
    public record Selection(String profileId, int profileVersion, Overrides overrides, int maxEvidenceAgeDays,
                            String updatedBy, java.time.Instant updatedAt, Profile effective) { }

    public static final int DEFAULT_MAX_EVIDENCE_AGE_DAYS = 90;

    public static class InvalidOverrideException extends IllegalArgumentException {
        private final List<String> problems;

        public InvalidOverrideException(List<String> problems) {
            super(String.join(" ", problems));
            this.problems = List.copyOf(problems);
        }

        public List<String> problems() { return problems; }
    }

    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;

    public PqcPolicyProfileService(JdbcTemplate jdbc, ObjectMapper mapper) {
        this.jdbc = jdbc;
        this.mapper = mapper;
    }

    public List<Profile> profiles() {
        return jdbc.query("""
                select profile_id, name, profile_version, citation_url, description, deadlines::text,
                       minimum_classical_bits, hndl_secrecy_years, custom
                  from platform.pqc_policy_profiles order by custom, profile_id
                """, (rs, row) -> new Profile(rs.getString(1), rs.getString(2), rs.getInt(3), rs.getString(4), rs.getString(5),
                parseDeadlines(rs.getString(6)), rs.getInt(7), rs.getInt(8), rs.getBoolean(9)));
    }

    public Optional<Profile> profile(String id) {
        return profiles().stream().filter(profile -> profile.id().equals(id)).findFirst();
    }

    /** The tenant's selection; a tenant that never chose follows the default profile without overrides. */
    public Selection selection(Tenant tenant) {
        List<Selection> stored = jdbc.query("""
                select profile_id, profile_version, overrides::text, updated_by, updated_at, max_evidence_age_days
                  from cbom_policy_selection where tenant_id = ?
                """, (rs, row) -> {
            Overrides overrides = parseOverrides(rs.getString(3));
            Profile profile = profile(rs.getString(1)).orElseGet(this::defaultProfile);
            java.sql.Timestamp at = rs.getTimestamp(5);
            return new Selection(profile.id(), profile.version(), overrides, rs.getInt(6), rs.getString(4),
                    at == null ? null : at.toInstant(), apply(profile, overrides));
        }, tenant.getId());
        if (!stored.isEmpty()) return stored.get(0);
        Profile profile = defaultProfile();
        return new Selection(profile.id(), profile.version(), Overrides.NONE, DEFAULT_MAX_EVIDENCE_AGE_DAYS, null, null, profile);
    }

    public Profile effective(Tenant tenant) {
        return selection(tenant).effective();
    }

    @Transactional
    public Selection update(Tenant tenant, String profileId, Overrides overrides, String actor) {
        return update(tenant, profileId, overrides, null, actor);
    }

    /** A null evidence age keeps the stored value (90 days for a first selection). */
    @Transactional
    public Selection update(Tenant tenant, String profileId, Overrides overrides, Integer maxEvidenceAgeDays, String actor) {
        if (maxEvidenceAgeDays != null && (maxEvidenceAgeDays < 7 || maxEvidenceAgeDays > 730)) {
            throw new InvalidOverrideException(List.of("The maximum evidence age must be between 7 and 730 days."));
        }
        int evidenceAge = maxEvidenceAgeDays != null ? maxEvidenceAgeDays : selection(tenant).maxEvidenceAgeDays();
        Profile profile = profile(profileId).orElseThrow(() ->
                new InvalidOverrideException(List.of("Unknown policy profile: " + profileId + ".")));
        Overrides requested = overrides == null ? Overrides.NONE : overrides;
        validate(profile, requested);
        jdbc.update("""
                insert into cbom_policy_selection (tenant_id, profile_id, profile_version, overrides, max_evidence_age_days,
                    updated_by, updated_at)
                values (?, ?, ?, ?::jsonb, ?, ?, now())
                on conflict (tenant_id) do update set profile_id = excluded.profile_id,
                    profile_version = excluded.profile_version, overrides = excluded.overrides,
                    max_evidence_age_days = excluded.max_evidence_age_days,
                    updated_by = excluded.updated_by, updated_at = excluded.updated_at
                """, tenant.getId(), profile.id(), profile.version(), json(requested), evidenceAge, actor);
        return selection(tenant);
    }

    /** Rejects any override that loosens the profile; every problem is reported at once. */
    static void validate(Profile profile, Overrides overrides) {
        List<String> problems = new ArrayList<>();
        for (Map.Entry<CbomCryptoFunctionClass, Deadline> entry : overrides.deadlines().entrySet()) {
            Deadline base = profile.deadlines().get(entry.getKey());
            Deadline wanted = entry.getValue();
            String function = entry.getKey().name();
            if (wanted == null) continue;
            if (wanted.deprecateAfter() != null && wanted.disallowAfter() != null
                    && wanted.disallowAfter().isBefore(wanted.deprecateAfter())) {
                problems.add(function + ": the disallow date cannot be before the deprecation date.");
            }
            if (base == null) {
                if (!profile.custom()) problems.add(function + ": " + profile.name() + " sets no deadline for this function.");
                continue;
            }
            if (later(wanted.deprecateAfter(), base.deprecateAfter())) {
                problems.add(function + ": deprecation " + wanted.deprecateAfter() + " is later than the profile's "
                        + base.deprecateAfter() + "; overrides can only bring dates forward.");
            }
            if (later(wanted.disallowAfter(), base.disallowAfter())) {
                problems.add(function + ": disallow " + wanted.disallowAfter() + " is later than the profile's "
                        + base.disallowAfter() + "; overrides can only bring dates forward.");
            }
        }
        if (overrides.minimumClassicalBits() != null) {
            if (overrides.minimumClassicalBits() < profile.minimumClassicalBits()) {
                problems.add("Minimum key size " + overrides.minimumClassicalBits() + " is below the profile's "
                        + profile.minimumClassicalBits() + " bits.");
            } else if (overrides.minimumClassicalBits() > 16_384) {
                problems.add("Minimum key size cannot exceed 16384 bits.");
            }
        }
        if (overrides.hndlSecrecyYears() != null) {
            if (overrides.hndlSecrecyYears() > profile.hndlSecrecyYears()) {
                problems.add("The harvest-now-decrypt-later threshold of " + overrides.hndlSecrecyYears()
                        + " years is longer than the profile's " + profile.hndlSecrecyYears() + " years.");
            } else if (overrides.hndlSecrecyYears() < 0) {
                problems.add("The harvest-now-decrypt-later threshold cannot be negative.");
            }
        }
        if (!problems.isEmpty()) throw new InvalidOverrideException(problems);
    }

    static Profile apply(Profile profile, Overrides overrides) {
        Map<CbomCryptoFunctionClass, Deadline> deadlines = new EnumMap<>(CbomCryptoFunctionClass.class);
        deadlines.putAll(profile.deadlines());
        overrides.deadlines().forEach((function, wanted) -> {
            if (wanted == null) return;
            Deadline base = deadlines.get(function);
            deadlines.put(function, new Deadline(
                    wanted.deprecateAfter() != null ? wanted.deprecateAfter() : base == null ? null : base.deprecateAfter(),
                    wanted.disallowAfter() != null ? wanted.disallowAfter() : base == null ? null : base.disallowAfter()));
        });
        return new Profile(profile.id(), profile.name(), profile.version(), profile.citationUrl(), profile.description(),
                Map.copyOf(deadlines),
                overrides.minimumClassicalBits() == null ? profile.minimumClassicalBits() : overrides.minimumClassicalBits(),
                overrides.hndlSecrecyYears() == null ? profile.hndlSecrecyYears() : overrides.hndlSecrecyYears(),
                profile.custom());
    }

    private Profile defaultProfile() {
        return profile(DEFAULT_PROFILE).orElseThrow(() ->
                new IllegalStateException("The default PQC policy profile " + DEFAULT_PROFILE + " is not seeded"));
    }

    private static boolean later(LocalDate wanted, LocalDate base) {
        return wanted != null && base != null && wanted.isAfter(base);
    }

    private Map<CbomCryptoFunctionClass, Deadline> parseDeadlines(String json) {
        try {
            Map<String, Map<String, String>> raw = mapper.readValue(json == null ? "{}" : json, DEADLINES);
            Map<CbomCryptoFunctionClass, Deadline> parsed = new EnumMap<>(CbomCryptoFunctionClass.class);
            raw.forEach((function, dates) -> parsed.put(CbomCryptoFunctionClass.valueOf(function),
                    new Deadline(date(dates.get("deprecateAfter")), date(dates.get("disallowAfter")))));
            return Map.copyOf(parsed);
        } catch (JsonProcessingException | IllegalArgumentException | DateTimeParseException e) {
            throw new IllegalStateException("Stored PQC deadlines are malformed", e);
        }
    }

    private Overrides parseOverrides(String json) {
        try {
            Map<String, Object> raw = mapper.readValue(json == null ? "{}" : json, new TypeReference<Map<String, Object>>() { });
            Object deadlines = raw.get("deadlines");
            Map<CbomCryptoFunctionClass, Deadline> parsed = deadlines == null ? Map.of()
                    : parseDeadlines(mapper.writeValueAsString(deadlines));
            return new Overrides(parsed, integer(raw.get("minimumClassicalBits")), integer(raw.get("hndlSecrecyYears")));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Stored PQC overrides are malformed", e);
        }
    }

    private String json(Overrides overrides) {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Map<String, String>> deadlines = new LinkedHashMap<>();
        overrides.deadlines().forEach((function, deadline) -> {
            if (deadline == null) return;
            Map<String, String> dates = new LinkedHashMap<>();
            if (deadline.deprecateAfter() != null) dates.put("deprecateAfter", deadline.deprecateAfter().toString());
            if (deadline.disallowAfter() != null) dates.put("disallowAfter", deadline.disallowAfter().toString());
            deadlines.put(function.name(), dates);
        });
        if (!deadlines.isEmpty()) out.put("deadlines", deadlines);
        if (overrides.minimumClassicalBits() != null) out.put("minimumClassicalBits", overrides.minimumClassicalBits());
        if (overrides.hndlSecrecyYears() != null) out.put("hndlSecrecyYears", overrides.hndlSecrecyYears());
        try {
            return mapper.writeValueAsString(out);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static LocalDate date(String value) {
        return value == null || value.isBlank() ? null : LocalDate.parse(value);
    }

    private static Integer integer(Object value) {
        return value instanceof Number number ? number.intValue() : null;
    }
}
