package com.linuxlogauditor.model;

/**
 * Time-series data point for failed vs. successful login charts.
 */
public record TimelinePoint(
    String label,
    long failedCount,
    long successfulCount
) {
}
