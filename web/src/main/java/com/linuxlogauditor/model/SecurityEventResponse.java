package com.linuxlogauditor.model;

/**
 * Public-safe REST API DTO representing a single parsed SSH authentication event.
 * Intentionally omits raw log file lines and host filesystem paths.
 */
public record SecurityEventResponse(
    long id,
    String timestamp,
    String outcome,
    String eventType,
    String authMethod,
    String username,
    String ipAddress,
    int port,
    String service
) {
    public static SecurityEventResponse from(AuthLogEntry entry) {
        return new SecurityEventResponse(
            entry.id(),
            entry.timestamp(),
            entry.outcome().name(),
            entry.eventType(),
            entry.authMethod(),
            entry.username(),
            entry.sourceIp(),
            entry.port(),
            entry.service()
        );
    }
}
