package com.linuxlogauditor.controller;

import com.linuxlogauditor.model.BlockingActionRecord;
import com.linuxlogauditor.service.IpBlockingService;
import com.linuxlogauditor.service.LogAnalysisService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * Displays suspicious IP blocking status in dry-run simulation mode.
 * Never executes arbitrary shell commands or firewall changes.
 */
@Controller
public class IpBlockingController {

    private final IpBlockingService ipBlockingService;
    private final LogAnalysisService logAnalysisService;

    public IpBlockingController(IpBlockingService ipBlockingService, LogAnalysisService logAnalysisService) {
        this.ipBlockingService = ipBlockingService;
        this.logAnalysisService = logAnalysisService;
    }

    @GetMapping("/blocking")
    public String viewBlocking(Model model) {
        model.addAttribute("activePage", "blocking");
        model.addAttribute("pageTitle", "IP Blocking & Dry-Run Policy");
        model.addAttribute("dryRunMode", ipBlockingService.isDryRunMode());
        model.addAttribute("threshold", ipBlockingService.getThreshold());
        model.addAttribute("suspiciousIps", ipBlockingService.getSuspiciousCandidates());
        model.addAttribute("allIps", logAnalysisService.getIpActivitySummaries());
        model.addAttribute("whitelistedIps", ipBlockingService.getWhitelistedIps());
        model.addAttribute("auditTrail", ipBlockingService.getBlockingAuditTrail());
        return "blocking";
    }

    @PostMapping("/blocking/simulate")
    public String simulateDryRun(
            @RequestParam("ipAddress") String ipAddress,
            RedirectAttributes redirectAttributes) {
        BlockingActionRecord record = ipBlockingService.simulateDryRunEvaluation(ipAddress);
        redirectAttributes.addFlashAttribute(
            "dryRunMessage",
            String.format("[%s] %s — %s", record.actionLabel(), record.ipAddress(), record.reason())
        );
        return "redirect:/blocking";
    }
}
