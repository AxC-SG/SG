package com.prototype.vulnwatch.service.assetidentity;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The one hostname normalizer for host identity (asset dedup requirements §9.1). It replaces the old "cut at the first
 * dot" logic, which turned {@code 10.0.0.5} into {@code 10} and merged {@code web-01.corp-a.com} with
 * {@code web-01.corp-b.com}.
 *
 * <p>A raw name becomes one of: an IP address, an EC2 instance ID, or a hostname (FQDN and/or short name). Only a short
 * name that passes {@link #usableAsMatchKey(String)} may be used to match two records.
 */
public final class HostIdentityNormalizer {

    /** What a raw host name turned out to be. Exactly one of ip, instanceId or shortHostname is set for usable input. */
    public record HostName(String ip, String cloudInstanceId, String fqdn, String shortHostname) {
        static final HostName EMPTY = new HostName(null, null, null, null);

        public boolean isIp() {
            return ip != null;
        }
    }

    private static final Pattern IPV4 = Pattern.compile("^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$");
    private static final Pattern IPV6 = Pattern.compile("^[0-9a-f:]*:[0-9a-f:.]*$");
    private static final Pattern EC2_INSTANCE_ID = Pattern.compile("^i-[0-9a-f]{8,17}$");
    private static final Pattern K8S_NODE = Pattern.compile("^k8s-\\w\\d*$");
    private static final Pattern MAC_LIKE = Pattern.compile("^([0-9a-f]{2}[-:]?){5}[0-9a-f]{2}$");
    private static final List<String> AWS_SUFFIXES = List.of(
            ".compute.amazonaws.com", ".compute-1.amazonaws.com", ".compute.internal", ".ec2.internal", ".amazonaws.com");

    /** Platform generic-name list (§9.1 step 6). Versioned with the code until tenant-editable lists ship. */
    static final Set<String> GENERIC_NAMES = Set.of(
            "localhost", "localhost.localdomain", "macbook-pro", "macbook-air", "macbook", "imac", "desktop", "laptop",
            "ubuntu", "debian", "centos", "fedora", "windows", "admin-pc", "user-pc", "pc", "workstation", "server",
            "host", "computer", "unknown", "none", "null", "default", "test", "android", "iphone", "ipad", "raspberrypi",
            "kali", "docker-desktop", "minikube");

    private HostIdentityNormalizer() {
    }

    public static HostName parse(String raw) {
        if (raw == null) return HostName.EMPTY;
        String value = raw.trim().toLowerCase(Locale.ROOT);
        int backslash = value.lastIndexOf('\\');
        if (backslash >= 0) value = value.substring(backslash + 1);
        while (value.endsWith(".")) value = value.substring(0, value.length() - 1);
        if (value.isEmpty()) return HostName.EMPTY;
        if (isIpAddress(value)) return new HostName(value, null, null, null);
        if (EC2_INSTANCE_ID.matcher(value).matches()) return new HostName(null, value, null, null);
        for (String suffix : AWS_SUFFIXES) {
            if (value.endsWith(suffix) && value.length() > suffix.length()) {
                value = value.substring(0, value.length() - suffix.length());
                break;
            }
        }
        if (isIpAddress(value)) return new HostName(value, null, null, null);
        int dot = value.indexOf('.');
        if (dot <= 0) return new HostName(null, null, null, value);
        return new HostName(null, null, value, value.substring(0, dot));
    }

    /**
     * The short name for a raw host name, or null when the name is an IP, an instance ID or empty. Never cuts an IP.
     */
    public static String shortHostname(String raw) {
        return parse(raw).shortHostname();
    }

    /** True when a short hostname is specific enough to match two records on (§9.1 step 6). */
    public static boolean usableAsMatchKey(String shortHostname) {
        if (shortHostname == null || shortHostname.length() < 3) return false;
        if (GENERIC_NAMES.contains(shortHostname)) return false;
        if (shortHostname.startsWith("ip-") || shortHostname.startsWith("ec2-")) return false;
        if (K8S_NODE.matcher(shortHostname).matches()) return false;
        if (MAC_LIKE.matcher(shortHostname).matches()) return false;
        if (EC2_INSTANCE_ID.matcher(shortHostname).matches()) return false;
        return !isIpAddress(shortHostname);
    }

    public static boolean isIpAddress(String value) {
        if (value == null || value.isEmpty()) return false;
        if (IPV4.matcher(value).matches()) return true;
        if (value.indexOf(':') < 0 || !IPV6.matcher(value).matches() || value.chars().filter(c -> c == ':').count() < 2) return false;
        try {
            // A string containing ':' is parsed as an IPv6 literal only; it never triggers a DNS lookup.
            return java.net.InetAddress.getByName(value) instanceof java.net.Inet6Address;
        } catch (java.net.UnknownHostException | SecurityException invalid) {
            return false;
        }
    }
}
