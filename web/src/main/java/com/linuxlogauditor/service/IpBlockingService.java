package com.linuxlogauditor.service;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.model.BlockingActionRecord;
import com.linuxlogauditor.model.IpActivitySummary;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Evaluates suspicious IP addresses and records safe dry-run audit decisions.
 * This service intentionally never executes shell commands or firewall tools.
 */
@Service
public class IpBlockingService {

    private static final DateTimeFormatter TIMESTAMP_FORMAT =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    private final LogAnalysisService logAnalysisService;
    private final AuditorProperties properties;
    private final List<BlockingActionRecord> auditTrail = new CopyOnWriteArrayList<>();
    private final AtomicLong sequence = new AtomicLong(1);

    public IpBlockingService(LogAnalysisService logAnalysisService, AuditorProperties properties) {
        this.logAnalysisService = logAnalysisService;
        this.properties = properties;
        seedInitialDryRunEvaluations();
    }

    public boolean isDryRunMode() {
        return properties.isDryRunMode();
    }

    public int getThreshold() {
        return properties.getFailedAttemptThreshold();
    }

    public List<String> getWhitelistedIps() {
        return properties.getWhitelistedIps();
    }

    public List<IpActivitySummary> getSuspiciousCandidates() {
        return logAnalysisService.getSuspiciousIps();
    }

    public List<BlockingActionRecord> getBlockingAuditTrail() {
        return auditTrail.stream()
            .sorted((a, b) -> Long.compare(b.id(), a.id()))
            .toList();
    }

    /**
     * Records a simulated dry-run block evaluation for a known suspicious IP.
     * Always runs in dry-run simulation mode and never invokes OS commands.
     */
    public BlockingActionRecord simulateDryRunEvaluation(String ipAddress) {
        IpActivitySummary summary = logAnalysisService.getIpActivitySummaries().stream()
            .filter(ip -> ip.ipAddress().equals(ipAddress))
            .findFirst()
            .orElse(null);

        if (summary == null) {
            return new BlockingActionRecord(
                sequence.getAndIncrement(),
                "unknown",
                0,
                true,
                "IGNORED",
                "IP address not found in current audit dataset.",
                TIMESTAMP_FORMAT.format(Instant.now()),
                false
            );
        }

        boolean whitelisted = summary.whitelisted();
        String actionLabel = whitelisted ? "SKIPPED (ALLOWLISTED)" : "DRY-RUN WOULD BLOCK";
        String reason = whitelisted
            ? "Trusted IP is protected by the allowlist."
            : String.format("Simulated UFW evaluation only (%d failed attempts >= threshold %d). No shell or firewall command executed.",
                summary.failedAttempts(), properties.getFailedAttemptThreshold());

        BlockingActionRecord record = new BlockingActionRecord(
            sequence.getAndIncrement(),
            summary.ipAddress(),
            summary.failedAttempts(),
            true,
            actionLabel,
            reason,
            TIMESTAMP_FORMAT.format(Instant.now()),
            whitelisted
        );
        auditTrail.add(record);
        return record;
    }

    private void seedInitialDryRunEvaluations() {
        for (IpActivitySummary ip : logAnalysisService.getSuspiciousIps()) {
            auditTrail.add(new BlockingActionRecord(
                sequence.getAndIncrement(),
                ip.ipAddress(),
                ip.failedAttempts(),
                true,
                "DRY-RUN WOULD BLOCK",
                String.format("Exceeded threshold (%d >= %d failed attempts); dry-run simulation only.",
                    ip.failedAttempts(), properties.getFailedAttemptThreshold()),
                "2026-12-05 12:25:00 UTC",
                false
            ));
        }
    }
}
