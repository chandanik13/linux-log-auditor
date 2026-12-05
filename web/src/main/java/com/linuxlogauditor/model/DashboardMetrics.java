package com.linuxlogauditor.model;

/**
 * High-level KPI metrics displayed on the main security overview dashboard.
 */
public record DashboardMetrics(
    long totalFailedLogins,
    int suspiciousIpCount,
    long successfulLogins,
    int totalLogEntries,
    boolean dryRunMode,
    int threshold,
    SecurityReport latestReport
) {
}
