package com.prototype.vulnwatch.client.http;

import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;
import com.prototype.vulnwatch.util.LogUtil;

/**
 * Fetches vendor advisory pages and extracts plain text for use as AI prompt context.
 * For MSRC CVEs, also queries the MSRC JSON API for structured patch/KB data.
 */
@Service("httpAdvisoryFetchService")
public class AdvisoryFetchService {

    private static final Logger log = LoggerFactory.getLogger(AdvisoryFetchService.class);
    private static final int MAX_CHARS_PER_URL = 3000;
    private static final int TOTAL_MAX_CHARS = 10000;

    private final RestTemplate restTemplate;

    public AdvisoryFetchService(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    /**
     * Fetches each advisory URL, strips HTML, and returns a combined text block.
     * For MSRC URLs, also queries the structured MSRC JSON API.
     */
    public String fetchAdvisoryContent(List<String> urls) {
        if (urls == null || urls.isEmpty()) return "";
        StringBuilder combined = new StringBuilder();
        for (String url : urls) {
            if (combined.length() >= TOTAL_MAX_CHARS) break;
            try {
                String text = fetchAndStrip(url);
                if (text != null && !text.isBlank()) {
                    combined.append("\n--- Advisory: ").append(url).append(" ---\n");
                    combined.append(text, 0, Math.min(text.length(), MAX_CHARS_PER_URL));
                    combined.append('\n');
                }
            } catch (Exception e) {
                throw new IllegalStateException("Vendor advisory retrieval is unavailable or incomplete", e);
            }
        }
        return combined.toString().trim();
    }

    /**
     * Queries the MSRC JSON API for a specific CVE and returns structured KB/patch info.
     * Returns empty string if the CVE is not a Microsoft CVE or the API is unreachable.
     */
    public String fetchMsrcPatchInfo(String cveId) {
        if (cveId == null || !cveId.toUpperCase().startsWith("CVE-")) return "";
        try {
            String apiUrl = "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct"
                    + "?%24filter=cveNumber%20eq%20%27" + cveId + "%27";
            HttpHeaders headers = new HttpHeaders();
            headers.set("Accept", "application/json");
            headers.set("User-Agent", "VulnWatch/1.0");
            HttpEntity<Void> req = new HttpEntity<>(headers);
            ResponseEntity<String> response = restTemplate.exchange(apiUrl, HttpMethod.GET, req, String.class);
            String body = response.getBody();
            if (body == null || body.isBlank()) return "";
            String truncated = body.length() > 4000 ? body.substring(0, 4000) : body;
            return "\n--- MSRC Affected Products API (JSON) for " + cveId + " ---\n" + truncated + "\n";
        } catch (Exception e) {
            throw new IllegalStateException("MSRC patch evidence is unavailable", e);
        }
    }

    private String fetchAndStrip(String url) {
        HttpHeaders headers = new HttpHeaders();
        headers.set("User-Agent", "Mozilla/5.0 (compatible; VulnWatch/1.0; advisory-fetch)");
        headers.set("Accept", "text/html,application/xhtml+xml,application/json");
        HttpEntity<Void> req = new HttpEntity<>(headers);
        ResponseEntity<String> response = restTemplate.exchange(url, HttpMethod.GET, req, String.class);
        String body = response.getBody();
        if (body == null) return null;
        String text = removeElements(removeElements(body, "style"), "script")
                          .replaceAll("<[^>]{0,500}>", " ")
                          .replaceAll("&amp;", "&")
                          .replaceAll("&lt;", "<")
                          .replaceAll("&gt;", ">")
                          .replaceAll("&nbsp;", " ")
                          .replaceAll("&quot;", "\"")
                          .replaceAll("\\s{2,}", " ")
                          .trim();
        StringBuilder out = new StringBuilder();
        for (String line : text.split("\\n")) {
            String lineValue = line.trim();
            if (lineValue.length() > 20) {
                out.append(lineValue).append('\n');
            }
        }
        return out.toString().trim();
    }

    /**
     * Replaces each {@code <tag ...>...</tag>} element (tag name case-insensitive) with a space, and drops everything from
     * an element that is never closed. A single forward scan: a regex such as {@code <style[^>]*>.*?</style>} rescans the
     * rest of the page from every unclosed opening tag, which is quadratic on a hostile page.
     */
    static String removeElements(String html, String tag) {
        String open = "<" + tag;
        String close = "</" + tag + ">";
        StringBuilder out = new StringBuilder(html.length());
        int position = 0;
        while (position < html.length()) {
            int start = indexOfIgnoreCase(html, open, position);
            if (start < 0) {
                out.append(html, position, html.length());
                break;
            }
            out.append(html, position, start).append(' ');
            int end = indexOfIgnoreCase(html, close, start + open.length());
            if (end < 0) {
                break;
            }
            position = end + close.length();
        }
        return out.toString();
    }

    private static int indexOfIgnoreCase(String text, String needle, int from) {
        for (int i = from; i <= text.length() - needle.length(); i++) {
            if (text.regionMatches(true, i, needle, 0, needle.length())) {
                return i;
            }
        }
        return -1;
    }
}
