package com.linuxlogauditor.model;

/**
 * Represents a parsed SSH authentication event from Linux auth logs.
 */
public record AuthLogEntry(
    long id,
    String timestamp,
    String host,
    String service,
    LoginOutcome outcome,
    String eventType,
    String authMethod,
    String username,
    String sourceIp,
    int port,
    String rawLine
) {
}
