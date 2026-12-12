package com.prototype.vulnwatch.service.assetidentity;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Platform exclusion lists (asset dedup requirements §9.2): values that many unrelated machines report and that must
 * never link two of them. Versioned with the code until tenant-editable, audited lists ship.
 */
public final class IdentityExclusions {

    static final Set<String> SERIALS = Set.of(
            "to be filled by o.e.m.", "to be filled by oem", "default string", "system serial number", "chassis serial number",
            "not specified", "not applicable", "not available", "none", "n/a", "na", "null", "unknown", "0", "00000000",
            "000000000000", "0000000000", "123456789", "1234567890", "1234567", "12345678", "serial", "invalid",
            "o.e.m.", "oem", "xxxxxxxx", "0123456789", "base board serial number",
            "empty", "undefined", "-", ".");

    private static final Pattern ONE_REPEATED_CHAR = Pattern.compile("^(.)\\1*$");
    private static final Pattern ALL_ZERO_OR_F_UUID = Pattern.compile("^[0-]+$|^[f-]+$");

    private IdentityExclusions() {
    }

    /** The normalized serial, or null when it is blank, too short or on the exclusion list. */
    public static String usableSerial(String raw) {
        if (raw == null) return null;
        String value = raw.trim().toLowerCase(Locale.ROOT);
        if (value.length() < 4 || SERIALS.contains(value) || ONE_REPEATED_CHAR.matcher(value).matches()) return null;
        if (value.startsWith("to be filled") || value.contains("serial number")) return null;
        return value.length() > 255 ? value.substring(0, 255) : value;
    }

    private static final Pattern MAC = Pattern.compile("^[0-9a-f]{12}$");
    static final Set<String> MACS = Set.of("000000000000", "ffffffffffff", "020000000000", "0242ac110002");
    /** Docker bridge default prefix; locally administered addresses are excluded separately. */
    private static final Set<String> MAC_PREFIXES = Set.of("0242ac");

    /** The MAC as 12 lowercase hex digits, or null when it is malformed, generic or locally administered. */
    public static String usableMac(String raw) {
        if (raw == null) return null;
        String value = raw.trim().toLowerCase(Locale.ROOT).replaceAll("[-:.]", "");
        if (!MAC.matcher(value).matches() || MACS.contains(value)) return null;
        if (MAC_PREFIXES.contains(value.substring(0, 6))) return null;
        int firstOctet = Integer.parseInt(value.substring(0, 2), 16);
        if ((firstOctet & 0x02) != 0 || (firstOctet & 0x01) != 0) return null; // locally administered or multicast
        return value;
    }

    /** Addresses that never identify a host: unspecified, loopback, link-local and the Docker bridge default. */
    public static boolean isBogonIp(String ip) {
        if (ip == null) return true;
        if (ip.indexOf(':') >= 0) {
            return ip.equals("::") || ip.equals("::1") || ip.startsWith("fe80:");
        }
        return ip.equals("0.0.0.0") || ip.startsWith("127.") || ip.startsWith("169.254.") || ip.equals("172.17.0.1")
                || ip.equals("255.255.255.255");
    }

    /** RFC 1918, carrier-grade NAT and IPv6 unique-local addresses. */
    public static boolean isPrivateIp(String ip) {
        if (ip == null) return false;
        if (ip.indexOf(':') >= 0) return ip.startsWith("fc") || ip.startsWith("fd");
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return false;
        int a = Integer.parseInt(parts[0]);
        int b = Integer.parseInt(parts[1]);
        return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b <= 127);
    }

    /** The normalized BIOS/SMBIOS UUID, or null when it is blank or all zeros / all F. */
    public static String usableBiosUuid(String raw) {
        if (raw == null) return null;
        String value = raw.trim().toLowerCase(Locale.ROOT);
        if (value.length() < 8 || ALL_ZERO_OR_F_UUID.matcher(value).matches()) return null;
        return value.length() > 64 ? value.substring(0, 64) : value;
    }
}
