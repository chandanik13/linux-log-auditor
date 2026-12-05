package com.linuxlogauditor.model;

import java.util.List;
import java.util.Map;

/**
 * Structured JSON summary returned by GET /api/security/summary.
 */
public record SecuritySummaryResponse(
    long totalFailedLogins,
    long totalSuccessfulLogins,
    int suspiciousIpCount,
    int totalEvents,
    int threshold,
    boolean dryRunMode,
    boolean emptyLog,
    String logSourceType,
    String statusMessage,
    String lastUpdated,
    List<String> timelineLabels,
    List<Long> timelineFailed,
    List<Long> timelineSuccess,
    Map<String, Long> methodBreakdown
) {
}
