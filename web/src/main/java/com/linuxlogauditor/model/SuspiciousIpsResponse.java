package com.linuxlogauditor.model;

import java.util.List;

/**
 * Structured JSON payload returned by GET /api/security/suspicious-ips.
 */
public record SuspiciousIpsResponse(
    int threshold,
    boolean dryRunMode,
    int suspiciousIpCount,
    List<IpActivitySummary> suspiciousIps,
    List<IpActivitySummary> allIpSummaries
) {
}
