package com.linuxlogauditor.controller;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.service.LogAnalysisService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Handles authentication log inspection, filtering, and per-IP attempt breakdowns.
 */
@Controller
public class AuthLogController {

    private final LogAnalysisService logAnalysisService;
    private final AuditorProperties properties;

    public AuthLogController(LogAnalysisService logAnalysisService, AuditorProperties properties) {
        this.logAnalysisService = logAnalysisService;
        this.properties = properties;
    }

    @GetMapping("/logs")
    public String viewLogs(
            @RequestParam(name = "outcome", defaultValue = "ALL") String outcome,
            @RequestParam(name = "q", defaultValue = "") String query,
            Model model) {

        model.addAttribute("activePage", "logs");
        model.addAttribute("pageTitle", "Authentication Logs");
        model.addAttribute("selectedOutcome", outcome.toUpperCase());
        model.addAttribute("searchQuery", query);
        model.addAttribute("entries", logAnalysisService.getFilteredEntries(outcome, query));
        model.addAttribute("failedEntries", logAnalysisService.getFailedEntries());
        model.addAttribute("successfulEntries", logAnalysisService.getSuccessfulEntries());
        model.addAttribute("ipSummaries", logAnalysisService.getIpActivitySummaries());
        model.addAttribute("totalFailed", logAnalysisService.countFailedLogins());
        model.addAttribute("totalSuccess", logAnalysisService.countSuccessfulLogins());
        model.addAttribute("suspiciousCount", logAnalysisService.getSuspiciousIps().size());
        model.addAttribute("threshold", properties.getFailedAttemptThreshold());
        model.addAttribute("dryRunMode", properties.isDryRunMode());

        return "logs";
    }
}
