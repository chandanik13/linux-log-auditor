package com.linuxlogauditor.controller;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.model.IpActivitySummary;
import com.linuxlogauditor.model.RiskLevel;
import com.linuxlogauditor.model.TimelinePoint;
import com.linuxlogauditor.service.LogAnalysisService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Provides login activity analytics views and JSON chart data for Chart.js.
 */
@Controller
public class AnalyticsController {

    private final LogAnalysisService logAnalysisService;
    private final AuditorProperties properties;

    public AnalyticsController(LogAnalysisService logAnalysisService, AuditorProperties properties) {
        this.logAnalysisService = logAnalysisService;
        this.properties = properties;
    }

    @GetMapping("/analytics")
    public String analytics(Model model) {
        model.addAttribute("activePage", "analytics");
        model.addAttribute("pageTitle", "Threat Analytics");
        model.addAttribute("totalFailed", logAnalysisService.countFailedLogins());
        model.addAttribute("totalSuccess", logAnalysisService.countSuccessfulLogins());
        model.addAttribute("suspiciousIps", logAnalysisService.getSuspiciousIps());
        model.addAttribute("ipSummaries", logAnalysisService.getIpActivitySummaries());
        model.addAttribute("threshold", properties.getFailedAttemptThreshold());
        model.addAttribute("dryRunMode", properties.isDryRunMode());
        return "analytics";
    }

    @GetMapping("/analytics/data")
    @ResponseBody
    public Map<String, Object> analyticsData() {
        List<TimelinePoint> timeline = logAnalysisService.getLoginTimeline();
        List<IpActivitySummary> ipSummaries = logAnalysisService.getIpActivitySummaries();

        long criticalCount = ipSummaries.stream().filter(ip -> ip.riskLevel() == RiskLevel.CRITICAL).count();
        long highCount = ipSummaries.stream().filter(ip -> ip.riskLevel() == RiskLevel.HIGH).count();
        long mediumCount = ipSummaries.stream().filter(ip -> ip.riskLevel() == RiskLevel.MEDIUM).count();
        long lowCount = ipSummaries.stream().filter(ip -> ip.riskLevel() == RiskLevel.LOW).count();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("timelineLabels", timeline.stream().map(TimelinePoint::label).toList());
        payload.put("timelineFailed", timeline.stream().map(TimelinePoint::failedCount).toList());
        payload.put("timelineSuccess", timeline.stream().map(TimelinePoint::successfulCount).toList());

        payload.put("ipLabels", ipSummaries.stream().map(IpActivitySummary::ipAddress).toList());
        payload.put("ipFailedCounts", ipSummaries.stream().map(IpActivitySummary::failedAttempts).toList());
        payload.put("ipSuccessCounts", ipSummaries.stream().map(IpActivitySummary::successfulAttempts).toList());
        payload.put("ipSuspiciousFlags", ipSummaries.stream().map(IpActivitySummary::suspicious).toList());

        payload.put("totalFailed", logAnalysisService.countFailedLogins());
        payload.put("totalSuccess", logAnalysisService.countSuccessfulLogins());
        payload.put("threshold", properties.getFailedAttemptThreshold());
        payload.put("riskCounts", List.of(criticalCount, highCount, mediumCount, lowCount));

        return payload;
    }
}
