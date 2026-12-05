package com.linuxlogauditor.service;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.model.AuthLogEntry;
import com.linuxlogauditor.model.IpActivitySummary;
import com.linuxlogauditor.model.LoginOutcome;
import com.linuxlogauditor.model.RiskLevel;
import com.linuxlogauditor.model.TimelinePoint;
import org.springframework.stereotype.Service;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Analyzes live authentication log entries from AuthLogService to compute failed/successful
 * login statistics, per-IP attempt breakdowns, suspicious IP classifications, and chart timelines.
 */
@Service
public class LogAnalysisService {

    private final AuthLogService authLogService;
    private final AuditorProperties properties;

    public LogAnalysisService(AuthLogService authLogService, AuditorProperties properties) {
        this.authLogService = authLogService;
        this.properties = properties;
    }

    public AuthLogService.LogReadResult readCurrentSnapshot() {
        return authLogService.readSnapshot();
    }

    public List<AuthLogEntry> getAllEntries() {
        return authLogService.readAuthEvents();
    }

    public List<AuthLogEntry> getFilteredEntries(String outcomeFilter, String query) {
        return filterEntries(authLogService.readAuthEvents(), outcomeFilter, query);
    }

    public List<AuthLogEntry> filterEntries(List<AuthLogEntry> entries, String outcomeFilter, String query) {
        String normalizedQuery = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        String normalizedOutcome = outcomeFilter == null ? "ALL" : outcomeFilter.trim().toUpperCase(Locale.ROOT);

        return entries.stream()
            .filter(entry -> switch (normalizedOutcome) {
                case "FAILED" -> entry.outcome() == LoginOutcome.FAILED;
                case "SUCCESS" -> entry.outcome() == LoginOutcome.SUCCESS;
                default -> true;
            })
            .filter(entry -> normalizedQuery.isEmpty()
                || entry.sourceIp().toLowerCase(Locale.ROOT).contains(normalizedQuery)
                || entry.username().toLowerCase(Locale.ROOT).contains(normalizedQuery)
                || entry.eventType().toLowerCase(Locale.ROOT).contains(normalizedQuery)
                || entry.authMethod().toLowerCase(Locale.ROOT).contains(normalizedQuery))
            .sorted(Comparator.comparingLong(AuthLogEntry::id).reversed())
            .toList();
    }

    public List<AuthLogEntry> getFailedEntries() {
        return authLogService.readAuthEvents().stream()
            .filter(entry -> entry.outcome() == LoginOutcome.FAILED)
            .sorted(Comparator.comparingLong(AuthLogEntry::id).reversed())
            .toList();
    }

    public List<AuthLogEntry> getSuccessfulEntries() {
        return authLogService.readAuthEvents().stream()
            .filter(entry -> entry.outcome() == LoginOutcome.SUCCESS)
            .sorted(Comparator.comparingLong(AuthLogEntry::id).reversed())
            .toList();
    }

    public long countFailedLogins() {
        return countFailedLogins(authLogService.readAuthEvents());
    }

    public long countFailedLogins(List<AuthLogEntry> entries) {
        return entries.stream()
            .filter(entry -> entry.outcome() == LoginOutcome.FAILED)
            .count();
    }

    public long countSuccessfulLogins() {
        return countSuccessfulLogins(authLogService.readAuthEvents());
    }

    public long countSuccessfulLogins(List<AuthLogEntry> entries) {
        return entries.stream()
            .filter(entry -> entry.outcome() == LoginOutcome.SUCCESS)
            .count();
    }

    public List<IpActivitySummary> getIpActivitySummaries() {
        return computeIpActivitySummaries(authLogService.readAuthEvents());
    }

    public List<IpActivitySummary> computeIpActivitySummaries(List<AuthLogEntry> entries) {
        Set<String> whitelist = Set.copyOf(properties.getWhitelistedIps());
        int threshold = properties.getFailedAttemptThreshold();

        Map<String, List<AuthLogEntry>> byIp = entries.stream()
            .collect(Collectors.groupingBy(AuthLogEntry::sourceIp, LinkedHashMap::new, Collectors.toList()));

        return byIp.entrySet().stream()
            .map(entry -> buildIpSummary(entry.getKey(), entry.getValue(), whitelist, threshold))
            .sorted(Comparator.comparingLong(IpActivitySummary::failedAttempts).reversed()
                .thenComparing(IpActivitySummary::ipAddress))
            .toList();
    }

    public List<IpActivitySummary> getSuspiciousIps() {
        return getIpActivitySummaries().stream()
            .filter(IpActivitySummary::suspicious)
            .toList();
    }

    public List<TimelinePoint> getLoginTimeline() {
        return computeLoginTimeline(authLogService.readAuthEvents());
    }

    public List<TimelinePoint> computeLoginTimeline(List<AuthLogEntry> entries) {
        Map<String, List<AuthLogEntry>> byHour = entries.stream()
            .collect(Collectors.groupingBy(
                entry -> extractHourBucket(entry.timestamp()),
                LinkedHashMap::new,
                Collectors.toList()
            ));

        return byHour.entrySet().stream()
            .map(bucket -> {
                long failed = bucket.getValue().stream()
                    .filter(e -> e.outcome() == LoginOutcome.FAILED)
                    .count();
                long success = bucket.getValue().stream()
                    .filter(e -> e.outcome() == LoginOutcome.SUCCESS)
                    .count();
                return new TimelinePoint(bucket.getKey(), failed, success);
            })
            .toList();
    }

    public Map<String, Long> computeMethodBreakdown(List<AuthLogEntry> entries) {
        return entries.stream()
            .collect(Collectors.groupingBy(
                AuthLogEntry::authMethod,
                LinkedHashMap::new,
                Collectors.counting()
            ));
    }

    private IpActivitySummary buildIpSummary(
            String ip,
            List<AuthLogEntry> entries,
            Set<String> whitelist,
            int threshold) {
        long failed = entries.stream().filter(e -> e.outcome() == LoginOutcome.FAILED).count();
        long success = entries.stream().filter(e -> e.outcome() == LoginOutcome.SUCCESS).count();
        boolean whitelisted = whitelist.contains(ip);
        boolean suspicious = !whitelisted && failed >= threshold;

        List<String> usernames = entries.stream()
            .map(AuthLogEntry::username)
            .distinct()
            .toList();

        List<String> authMethods = entries.stream()
            .map(AuthLogEntry::authMethod)
            .distinct()
            .toList();

        String lastSeen = entries.get(entries.size() - 1).timestamp();
        RiskLevel riskLevel = determineRiskLevel(failed, whitelisted, threshold);
        String blockingStatus = determineBlockingStatus(whitelisted, suspicious);

        return new IpActivitySummary(
            ip,
            failed,
            success,
            usernames,
            authMethods,
            whitelisted,
            suspicious,
            riskLevel,
            blockingStatus,
            lastSeen
        );
    }

    private RiskLevel determineRiskLevel(long failedAttempts, boolean whitelisted, int threshold) {
        if (whitelisted || failedAttempts == 0) {
            return RiskLevel.LOW;
        }
        if (failedAttempts >= threshold + 3) {
            return RiskLevel.CRITICAL;
        }
        if (failedAttempts >= threshold) {
            return RiskLevel.HIGH;
        }
        if (failedAttempts >= 2) {
            return RiskLevel.MEDIUM;
        }
        return RiskLevel.LOW;
    }

    private String determineBlockingStatus(boolean whitelisted, boolean suspicious) {
        if (whitelisted) {
            return "Trusted (Allowlisted)";
        }
        if (suspicious) {
            return properties.isDryRunMode() ? "Dry-Run Flagged" : "Review Required";
        }
        return "Monitoring";
    }

    private String extractHourBucket(String timestamp) {
        if (timestamp == null || timestamp.isBlank()) {
            return "Unknown";
        }
        // Handle ISO-8601 timestamps: "2026-12-05T11:12:44..." -> "11:00"
        int tIndex = timestamp.indexOf('T');
        if (tIndex > 0 && timestamp.length() >= tIndex + 3) {
            return timestamp.substring(tIndex + 1, tIndex + 3) + ":00";
        }
        // Handle classic syslog timestamps: "Dec 05 08:01:12" -> "08:00"
        String[] parts = timestamp.split("\\s+");
        if (parts.length >= 3 && parts[2].length() >= 2) {
            return parts[2].substring(0, 2) + ":00";
        }
        return timestamp;
    }
}
