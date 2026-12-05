package com.linuxlogauditor.controller;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.model.DashboardMetrics;
import com.linuxlogauditor.service.LogAnalysisService;
import com.linuxlogauditor.service.SecurityReportService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Serves the primary cybersecurity monitoring dashboard overview.
 */
@Controller
public class DashboardController {

    private final LogAnalysisService logAnalysisService;
    private final SecurityReportService securityReportService;
    private final AuditorProperties properties;

    public DashboardController(
            LogAnalysisService logAnalysisService,
            SecurityReportService securityReportService,
            AuditorProperties properties) {
        this.logAnalysisService = logAnalysisService;
        this.securityReportService = securityReportService;
        this.properties = properties;
    }

    @GetMapping({"/", "/dashboard"})
    public String dashboard(Model model) {
        long totalFailed = logAnalysisService.countFailedLogins();
        long totalSuccess = logAnalysisService.countSuccessfulLogins();
        var suspiciousIps = logAnalysisService.getSuspiciousIps();
        var latestReport = securityReportService.getLatestReport();
        var allLogs = logAnalysisService.getFilteredEntries("ALL", "");

        DashboardMetrics metrics = new DashboardMetrics(
            totalFailed,
            suspiciousIps.size(),
            totalSuccess,
            allLogs.size(),
            properties.isDryRunMode(),
            properties.getFailedAttemptThreshold(),
            latestReport
        );

        model.addAttribute("activePage", "dashboard");
        model.addAttribute("pageTitle", "Security Overview");
        model.addAttribute("metrics", metrics);
        model.addAttribute("suspiciousIps", suspiciousIps);
        model.addAttribute("ipSummaries", logAnalysisService.getIpActivitySummaries());
        model.addAttribute("recentLogs", allLogs.stream().limit(8).toList());

        return "dashboard";
    }
}
