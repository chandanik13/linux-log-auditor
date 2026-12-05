package com.linuxlogauditor.model;

import java.util.List;

/**
 * Represents a daily or on-demand Linux security audit report.
 */
public record SecurityReport(
    String id,
    String title,
    String reportDate,
    String generatedAt,
    long totalFailedLogins,
    long totalSuccessfulLogins,
    int suspiciousIpCount,
    RiskLevel overallRisk,
    String summary,
    List<IpActivitySummary> topAttackingIps,
    String rawContent
) {
}
