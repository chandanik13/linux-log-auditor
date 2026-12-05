package com.linuxlogauditor.model;

/**
 * Risk classification assigned to an IP address or security report.
 */
public enum RiskLevel {
    LOW("Low", "success"),
    MEDIUM("Medium", "info"),
    HIGH("High", "warning"),
    CRITICAL("Critical", "danger");

    private final String displayName;
    private final String badgeTone;

    RiskLevel(String displayName, String badgeTone) {
        this.displayName = displayName;
        this.badgeTone = badgeTone;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getBadgeTone() {
        return badgeTone;
    }
}
