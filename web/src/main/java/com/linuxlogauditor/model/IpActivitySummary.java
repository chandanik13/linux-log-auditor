package com.linuxlogauditor.model;

import java.util.List;

/**
 * Aggregated login statistics and threat classification for a single source IP.
 */
public record IpActivitySummary(
    String ipAddress,
    long failedAttempts,
    long successfulAttempts,
    List<String> targetedUsernames,
    List<String> authMethods,
    boolean whitelisted,
    boolean suspicious,
    RiskLevel riskLevel,
    String blockingStatus,
    String lastSeen
) {
}
