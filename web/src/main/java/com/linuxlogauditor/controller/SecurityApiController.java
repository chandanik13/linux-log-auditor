package com.linuxlogauditor.controller;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.model.AuthLogEntry;
import com.linuxlogauditor.model.IpActivitySummary;
import com.linuxlogauditor.model.SecurityEventResponse;
import com.linuxlogauditor.model.SecuritySummaryResponse;
import com.linuxlogauditor.model.SuspiciousIpsResponse;
import com.linuxlogauditor.model.TimelinePoint;
import com.linuxlogauditor.service.AuthLogService;
import com.linuxlogauditor.service.LogAnalysisService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Authenticated REST API providing real-time parsed SSH security summaries,
 * recent authentication events, and suspicious IP metrics.
 * Never accepts arbitrary file paths or exposes raw log files.
 */
@RestController
@RequestMapping("/api/security")
public class SecurityApiController {

    private final LogAnalysisService logAnalysisService;
    private final AuditorProperties properties;

    public SecurityApiController(LogAnalysisService logAnalysisService, AuditorProperties properties) {
        this.logAnalysisService = logAnalysisService;
        this.properties = properties;
    }

    @GetMapping("/summary")
    public SecuritySummaryResponse summary() {
        AuthLogService.LogReadResult snapshot = logAnalysisService.readCurrentSnapshot();
        List<AuthLogEntry> entries = snapshot.entries();

        long totalFailed = logAnalysisService.countFailedLogins(entries);
        long totalSuccess = logAnalysisService.countSuccessfulLogins(entries);
        List<IpActivitySummary> ipSummaries = logAnalysisService.computeIpActivitySummaries(entries);
        int suspiciousCount = (int) ipSummaries.stream().filter(IpActivitySummary::suspicious).count();
        List<TimelinePoint> timeline = logAnalysisService.computeLoginTimeline(entries);
        Map<String, Long> methodBreakdown = logAnalysisService.computeMethodBreakdown(entries);

        return new SecuritySummaryResponse(
            totalFailed,
            totalSuccess,
            suspiciousCount,
            entries.size(),
            properties.getFailedAttemptThreshold(),
            properties.isDryRunMode(),
            snapshot.emptyLog(),
            snapshot.sourceType(),
            snapshot.statusMessage(),
            snapshot.readAt(),
            timeline.stream().map(TimelinePoint::label).toList(),
            timeline.stream().map(TimelinePoint::failedCount).toList(),
            timeline.stream().map(TimelinePoint::successfulCount).toList(),
            methodBreakdown
        );
    }

    @GetMapping("/events")
    public List<SecurityEventResponse> events(
            @RequestParam(name = "outcome", defaultValue = "ALL") String outcome,
            @RequestParam(name = "limit", defaultValue = "25") int limit) {
        int safeLimit = Math.min(Math.max(limit, 1), 200);
        List<AuthLogEntry> filtered = logAnalysisService.getFilteredEntries(outcome, "");
        return filtered.stream()
            .limit(safeLimit)
            .map(SecurityEventResponse::from)
            .toList();
    }

    @GetMapping("/suspicious-ips")
    public SuspiciousIpsResponse suspiciousIps() {
        List<IpActivitySummary> allSummaries = logAnalysisService.getIpActivitySummaries();
        List<IpActivitySummary> flagged = allSummaries.stream()
            .filter(IpActivitySummary::suspicious)
            .toList();

        return new SuspiciousIpsResponse(
            properties.getFailedAttemptThreshold(),
            properties.isDryRunMode(),
            flagged.size(),
            flagged,
            allSummaries
        );
    }
}
