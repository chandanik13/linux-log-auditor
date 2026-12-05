package com.linuxlogauditor.model;

/**
 * Audit trail entry representing a simulated dry-run IP blocking evaluation.
 */
public record BlockingActionRecord(
    long id,
    String ipAddress,
    long failedAttempts,
    boolean dryRun,
    String actionLabel,
    String reason,
    String recordedAt,
    boolean whitelisted
) {
}
