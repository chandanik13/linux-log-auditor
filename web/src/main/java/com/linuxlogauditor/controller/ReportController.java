package com.linuxlogauditor.controller;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.model.SecurityReport;
import com.linuxlogauditor.service.SecurityReportService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.server.ResponseStatusException;

import static org.springframework.http.HttpStatus.NOT_FOUND;

/**
 * Serves security audit report listings and detailed report inspection pages.
 */
@Controller
public class ReportController {

    private final SecurityReportService securityReportService;
    private final AuditorProperties properties;

    public ReportController(SecurityReportService securityReportService, AuditorProperties properties) {
        this.securityReportService = securityReportService;
        this.properties = properties;
    }

    @GetMapping("/reports")
    public String listReports(Model model) {
        model.addAttribute("activePage", "reports");
        model.addAttribute("pageTitle", "Security Reports");
        model.addAttribute("reports", securityReportService.getAllReports());
        model.addAttribute("latestReport", securityReportService.getLatestReport());
        model.addAttribute("dryRunMode", properties.isDryRunMode());
        return "reports";
    }

    @GetMapping("/reports/{id}")
    public String viewReport(@PathVariable String id, Model model) {
        SecurityReport report = securityReportService.findById(id)
            .orElseThrow(() -> new ResponseStatusException(NOT_FOUND, "Security report not found"));

        model.addAttribute("activePage", "reports");
        model.addAttribute("pageTitle", report.title());
        model.addAttribute("report", report);
        model.addAttribute("dryRunMode", properties.isDryRunMode());
        return "report-detail";
    }
}
