package com.prototype.vulnwatch.service.assetidentity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * The only writer of {@code asset_identity_observation} (asset dedup requirements §10.2). Connectors call
 * {@link #observeHost} after their asset upsert, inside their own transaction and tenant context;
 * {@link #deriveFromAssets} fills what the asset row already holds (cloud instance IDs, the host name) for every host,
 * including hosts whose connector does not report observations yet.
 *
 * <p>Signals from several sources that write the same asset (a patch device matched to a CMDB host) are merged: a
 * non-null value replaces the stored one, a null keeps it.
 */
@Service
public class AssetIdentityObservationService {

    static final int MAX_ARRAY_VALUES = 30;
    private static final Pattern AWS_INSTANCE = Pattern.compile(":instance/(i-[0-9a-f]{8,17})$");
    private static final Pattern GCP_INSTANCE = Pattern.compile("^//compute\\.googleapis\\.com/projects/[^/]+/zones/[^/]+/instances/([^/]+)$");

    /** Identity signals one source reports for one host. Any value may be null. */
    public record HostSignals(
            String sourceSystem,
            String connectorInstanceId,
            String hostname,
            String serialNumber,
            String biosUuid,
            String cmdbObjectId,
            String cloudProvider,
            String cloudInstanceId,
            List<String> macAddresses,
            List<String> ipAddresses
    ) {
        public static HostSignals of(String sourceSystem, String hostname, String serialNumber) {
            return new HostSignals(sourceSystem, null, hostname, serialNumber, null, null, null, null, List.of(), List.of());
        }
    }

    /** The normalized row that is stored. Package-private for tests. */
    record Observation(
            String sourceSystem, String connectorInstanceId, String cloudProvider, String cloudInstanceId,
            String cmdbObjectId, String serialNumber, String biosUuid, String fqdn, String shortHostname,
            List<String> macAddresses, List<String> privateIps, List<String> publicIps
    ) {
        String hash() {
            return sha256(String.join("|", String.valueOf(sourceSystem), String.valueOf(connectorInstanceId),
                    String.valueOf(cloudProvider), String.valueOf(cloudInstanceId), String.valueOf(cmdbObjectId),
                    String.valueOf(serialNumber), String.valueOf(biosUuid), String.valueOf(fqdn), String.valueOf(shortHostname),
                    String.join(",", macAddresses), String.join(",", privateIps), String.join(",", publicIps)));
        }
    }

    private final JdbcTemplate jdbc;

    public AssetIdentityObservationService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Records what one source reports for a host asset. Must run in the caller's tenant context and transaction. */
    public void observeHost(UUID assetId, HostSignals signals) {
        if (assetId == null || signals == null) return;
        upsert(assetId, normalize(signals));
    }

    /**
     * Creates an observation for every host asset that has none, and fills the cloud instance ID of cloud hosts from
     * the asset row (§7.1: provider + instance ID). Returns the number of rows written.
     */
    public int deriveFromAssets(int limit) {
        List<Object[]> rows = jdbc.query("""
                SELECT a.id, a.identifier, a.name, a.cloud_provider, a.cloud_arn
                  FROM assets a
                  LEFT JOIN asset_identity_observation o ON o.asset_id = a.id
                 WHERE a.type = 'HOST'
                   AND (o.asset_id IS NULL OR (a.cloud_provider IS NOT NULL AND o.cloud_instance_id IS NULL))
                 ORDER BY a.id
                 LIMIT ?
                """, (rs, i) -> new Object[] {rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5)},
                limit);
        int written = 0;
        for (Object[] row : rows) {
            String identifier = (String) row[1];
            String provider = lower((String) row[3]);
            String instanceId = cloudInstanceId(provider, identifier, (String) row[4]);
            HostSignals signals = new HostSignals(sourceSystemFor(identifier, provider), null, (String) row[2], null, null, null,
                    instanceId == null ? null : provider, instanceId, List.of(), List.of());
            upsert((UUID) row[0], normalize(signals));
            written++;
        }
        return written;
    }

    /**
     * Adds the serial number and hostname a patch tool reports to the observation of the host its device was matched
     * to (patch devices are often matched to an existing CMDB host, so they have no observation of their own).
     */
    public int mergePatchDeviceSignals(int limit) {
        List<Object[]> rows = jdbc.query("""
                SELECT d.asset_id, d.provider, d.hostname, d.serial_number
                  FROM device_identities d
                  JOIN asset_identity_observation o ON o.asset_id = d.asset_id
                 WHERE o.serial_number IS NULL AND d.serial_number IS NOT NULL
                 ORDER BY d.asset_id, d.provider, d.external_id
                 LIMIT ?
                """, (rs, i) -> new Object[] {rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4)}, limit);
        int written = 0;
        for (Object[] row : rows) {
            if (IdentityExclusions.usableSerial((String) row[3]) == null) continue;
            HostSignals signals = new HostSignals("patch-" + lower((String) row[1]), null, (String) row[2], (String) row[3],
                    null, null, null, null, List.of(), List.of());
            upsert((UUID) row[0], normalize(signals));
            written++;
        }
        return written;
    }

    static Observation normalize(HostSignals s) {
        HostIdentityNormalizer.HostName name = HostIdentityNormalizer.parse(s.hostname());
        String provider = lower(s.cloudProvider());
        String instanceId = trimLower(s.cloudInstanceId(), 255);
        // A host named by its EC2 instance ID reports that ID, not a hostname (§9.1 step 3).
        if (instanceId == null && name.cloudInstanceId() != null) {
            instanceId = name.cloudInstanceId();
            provider = provider == null ? "aws" : provider;
        }
        Set<String> ips = new LinkedHashSet<>();
        if (name.ip() != null) ips.add(name.ip());
        for (String ip : s.ipAddresses() == null ? List.<String>of() : s.ipAddresses()) {
            String value = trimLower(ip, 64);
            if (value != null && HostIdentityNormalizer.isIpAddress(value)) ips.add(value);
        }
        List<String> privateIps = new ArrayList<>();
        List<String> publicIps = new ArrayList<>();
        for (String ip : ips) {
            if (IdentityExclusions.isBogonIp(ip)) continue;
            (IdentityExclusions.isPrivateIp(ip) ? privateIps : publicIps).add(ip);
        }
        List<String> macs = new ArrayList<>();
        for (String mac : s.macAddresses() == null ? List.<String>of() : s.macAddresses()) {
            String value = IdentityExclusions.usableMac(mac);
            if (value != null && !macs.contains(value)) macs.add(value);
        }
        return new Observation(
                truncate(lower(s.sourceSystem()) == null ? "unknown" : lower(s.sourceSystem()), 64),
                truncate(trim(s.connectorInstanceId()), 255),
                instanceId == null ? null : truncate(provider, 32),
                instanceId,
                trimLower(s.cmdbObjectId(), 255),
                IdentityExclusions.usableSerial(s.serialNumber()),
                IdentityExclusions.usableBiosUuid(s.biosUuid()),
                truncate(name.fqdn(), 255),
                truncate(name.shortHostname(), 255),
                cap(macs), cap(privateIps), cap(publicIps));
    }

    private void upsert(UUID assetId, Observation o) {
        jdbc.update("""
                INSERT INTO asset_identity_observation (asset_id, source_system, connector_instance_id, cloud_provider,
                       cloud_instance_id, cmdb_object_id, serial_number, bios_uuid, fqdn, short_hostname, mac_addresses,
                       private_ips, public_ips, observed_at, observation_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::text[], ?::text[]::inet[], ?::text[]::inet[], now(), ?)
                ON CONFLICT (asset_id) DO UPDATE SET
                       connector_instance_id = coalesce(excluded.connector_instance_id, asset_identity_observation.connector_instance_id),
                       cloud_provider = coalesce(excluded.cloud_provider, asset_identity_observation.cloud_provider),
                       cloud_instance_id = coalesce(excluded.cloud_instance_id, asset_identity_observation.cloud_instance_id),
                       cmdb_object_id = coalesce(excluded.cmdb_object_id, asset_identity_observation.cmdb_object_id),
                       serial_number = coalesce(excluded.serial_number, asset_identity_observation.serial_number),
                       bios_uuid = coalesce(excluded.bios_uuid, asset_identity_observation.bios_uuid),
                       fqdn = coalesce(excluded.fqdn, asset_identity_observation.fqdn),
                       short_hostname = coalesce(excluded.short_hostname, asset_identity_observation.short_hostname),
                       mac_addresses = CASE WHEN cardinality(excluded.mac_addresses) > 0 THEN excluded.mac_addresses
                                            ELSE asset_identity_observation.mac_addresses END,
                       private_ips = CASE WHEN cardinality(excluded.private_ips) > 0 THEN excluded.private_ips
                                          ELSE asset_identity_observation.private_ips END,
                       public_ips = CASE WHEN cardinality(excluded.public_ips) > 0 THEN excluded.public_ips
                                         ELSE asset_identity_observation.public_ips END,
                       observed_at = now(),
                       observation_hash = excluded.observation_hash
                """,
                assetId, o.sourceSystem(), o.connectorInstanceId(), o.cloudProvider(), o.cloudInstanceId(), o.cmdbObjectId(),
                o.serialNumber(), o.biosUuid(), o.fqdn(), o.shortHostname(), pgArray(o.macAddresses()),
                pgArray(o.privateIps()), pgArray(o.publicIps()), o.hash());
    }

    /** The provider instance ID held in a cloud host's identifier or ARN, or null. */
    public static String cloudInstanceId(String provider, String identifier, String arn) {
        if (provider == null) return null;
        switch (provider) {
            case "aws" -> {
                for (String candidate : new String[] {arn, identifier}) {
                    if (candidate == null) continue;
                    Matcher m = AWS_INSTANCE.matcher(candidate.trim().toLowerCase(Locale.ROOT));
                    if (m.find()) return m.group(1);
                }
                return null;
            }
            case "gcp" -> {
                if (identifier == null) return null;
                Matcher m = GCP_INSTANCE.matcher(identifier.trim());
                return m.matches() ? m.group(1).toLowerCase(Locale.ROOT) : null;
            }
            case "azure" -> {
                // Azure resource IDs are case-insensitive (§17.2 A0).
                return identifier == null || identifier.isBlank() ? null : truncate(identifier.trim().toLowerCase(Locale.ROOT), 255);
            }
            default -> {
                return null;
            }
        }
    }

    /** The source system implied by an asset identifier, for hosts whose connector reports no observation yet. */
    static String sourceSystemFor(String identifier, String provider) {
        if (provider != null) return provider;
        String value = identifier == null ? "" : identifier.toLowerCase(Locale.ROOT);
        if (value.startsWith("patch-device:")) {
            int end = value.indexOf(':', "patch-device:".length());
            return "patch-" + (end > 0 ? value.substring("patch-device:".length(), end) : "unknown");
        }
        if (value.startsWith("ci:")) return "cmdb";
        return "unknown";
    }

    /** A multi-valued source field ("a, b; c") as its values; a source that sends one value gives a one-item list. */
    public static List<String> splitValues(String raw) {
        if (raw == null || raw.isBlank()) return List.of();
        List<String> out = new ArrayList<>();
        for (String part : raw.split("[,;\\s]+")) {
            if (!part.isBlank() && out.size() < MAX_ARRAY_VALUES * 2) out.add(part.trim());
        }
        return out;
    }

    private static List<String> cap(List<String> values) {
        return values.size() > MAX_ARRAY_VALUES ? List.copyOf(values.subList(0, MAX_ARRAY_VALUES)) : List.copyOf(values);
    }

    private static String pgArray(List<String> values) {
        StringBuilder out = new StringBuilder("{");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) out.append(',');
            out.append('"').append(values.get(i).replace("\\", "\\\\").replace("\"", "\\\"")).append('"');
        }
        return out.append('}').toString();
    }

    private static String trim(String value) {
        if (value == null) return null;
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static String lower(String value) {
        String trimmed = trim(value);
        return trimmed == null ? null : trimmed.toLowerCase(Locale.ROOT);
    }

    private static String trimLower(String value, int max) {
        return truncate(lower(value), max);
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
