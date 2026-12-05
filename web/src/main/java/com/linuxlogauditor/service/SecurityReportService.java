package com.linuxlogauditor.service;

import com.linuxlogauditor.model.AuthLogEntry;
import com.linuxlogauditor.model.IpActivitySummary;
import com.linuxlogauditor.model.RiskLevel;
import com.linuxlogauditor.model.SecurityReport;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Provides live and archived security audit reports aligned with the Linux Log Auditor CLI report format.
 */
@Service
public class SecurityReportService {

    private static final DateTimeFormatter REPORT_TIMESTAMP =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    private final LogAnalysisService logAnalysisService;

    public SecurityReportService(LogAnalysisService logAnalysisService) {
        this.logAnalysisService = logAnalysisService;
    }

    public List<SecurityReport> getAllReports() {
        SecurityReport liveReport = buildLiveReport();
        List<IpActivitySummary> dec04Ips = List.of(
            new IpActivitySummary("203.0.113.5", 6, 0, List.of("admin", "root", "test", "guest"),
                List.of("password"), false, true, RiskLevel.HIGH, "Dry-Run Flagged", "Dec 04 10:06:12"),
            new IpActivitySummary("198.51.100.7", 2, 0, List.of("user", "guest"),
                List.of("password"), false, false, RiskLevel.MEDIUM, "Monitoring", "Dec 04 10:08:12")
        );
        SecurityReport dec04 = new SecurityReport(
            "report-2026-12-04",
            "Daily SSH Security Audit — Dec 04, 2026",
            "2026-12-04",
            "2026-12-04 23:55:00 UTC",
            8,
            1,
            1,
            RiskLevel.HIGH,
            "Baseline audit derived from sample-auth.log activity: one IP exceeded the 5-attempt threshold; one legitimate login observed.",
            dec04Ips,
            formatRawReport("Dec 04 23:55:00 UTC 2026", 8, dec04Ips, 1)
        );

        List<IpActivitySummary> dec03Ips = List.of(
            new IpActivitySummary("192.0.2.44", 3, 0, List.of("root", "support"),
                List.of("password"), false, false, RiskLevel.MEDIUM, "Monitoring", "Dec 03 18:14:20")
        );
        SecurityReport dec03 = new SecurityReport(
            "report-2026-12-03",
            "Daily SSH Security Audit — Dec 03, 2026",
            "2026-12-03",
            "2026-12-03 23:55:00 UTC",
            3,
            4,
            0,
            RiskLevel.LOW,
            "Low-intensity SSH probing observed; no IP exceeded the automated blocking threshold.",
            dec03Ips,
            formatRawReport("Dec 03 23:55:00 UTC 2026", 3, dec03Ips, 4)
        );

        return List.of(liveReport, dec04, dec03);
    }

    public SecurityReport getLatestReport() {
        return getAllReports().getFirst();
    }

    public Optional<SecurityReport> findById(String id) {
        return getAllReports().stream()
            .filter(report -> report.id().equals(id))
            .findFirst();
    }

    private SecurityReport buildLiveReport() {
        List<AuthLogEntry> entries = logAnalysisService.getAllEntries();
        List<IpActivitySummary> allIps = logAnalysisService.computeIpActivitySummaries(entries);
        List<IpActivitySummary> topAttacking = allIps.stream()
            .filter(ip -> ip.failedAttempts() > 0)
            .toList();

        long failedToday = logAnalysisService.countFailedLogins(entries);
        long successToday = logAnalysisService.countSuccessfulLogins(entries);
        int suspiciousToday = (int) allIps.stream().filter(IpActivitySummary::suspicious).count();
        RiskLevel risk = suspiciousToday >= 3 ? RiskLevel.CRITICAL
            : (suspiciousToday >= 1 ? RiskLevel.HIGH : (failedToday > 0 ? RiskLevel.MEDIUM : RiskLevel.LOW));

        String summary = entries.isEmpty()
            ? "No SSH authentication events were detected in the currently monitored log file."
            : String.format(
                "Live SSH log audit parsed %d failed and %d successful events across %d unique source IPs (%d exceeding threshold).",
                failedToday, successToday, allIps.size(), suspiciousToday
            );

        String now = REPORT_TIMESTAMP.format(Instant.now());
        return new SecurityReport(
            "report-2026-12-05",
            "Live SSH Security Audit — Current Feed",
            "2026-12-05",
            now,
            failedToday,
            successToday,
            suspiciousToday,
            risk,
            summary,
            topAttacking,
            formatRawReport(now, failedToday, topAttacking, successToday)
        );
    }

    private String formatRawReport(
            String dateHeader,
            long totalFailed,
            List<IpActivitySummary> attackingIps,
            long totalSuccess) {
        String ipRows = attackingIps.isEmpty()
            ? "   (none)"
            : attackingIps.stream()
                .map(ip -> String.format("   %4d %s  [%s]", ip.failedAttempts(), ip.ipAddress(), ip.riskLevel().getDisplayName().toUpperCase()))
                .collect(Collectors.joining("\n"));

        return """
            ===== LINUX SECURITY REPORT =====
            Date: %s

            Total Failed Logins:
            %d

            Top Attacking IPs:
            %s

            Successful Logins Recorded:
            %d

            Dry-Run Enforcement:
            ACTIVE (No automated firewall changes executed via web UI)
            """.formatted(dateHeader, totalFailed, ipRows, totalSuccess);
    }
}
