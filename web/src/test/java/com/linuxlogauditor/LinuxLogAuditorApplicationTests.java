package com.linuxlogauditor;

import com.linuxlogauditor.service.IpBlockingService;
import com.linuxlogauditor.service.LogAnalysisService;
import com.linuxlogauditor.service.SecurityReportService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class LinuxLogAuditorApplicationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private LogAnalysisService logAnalysisService;

    @Autowired
    private SecurityReportService securityReportService;

    @Autowired
    private IpBlockingService ipBlockingService;

    @Test
    void contextLoadsAndDryRunIsEnabledByDefault() {
        assertThat(logAnalysisService.countFailedLogins()).isPositive();
        assertThat(logAnalysisService.countSuccessfulLogins()).isPositive();
        assertThat(logAnalysisService.getSuspiciousIps()).isNotEmpty();
        assertThat(securityReportService.getAllReports()).isNotEmpty();
        assertThat(ipBlockingService.isDryRunMode()).isTrue();
    }

    @Test
    void unauthenticatedRequestsRedirectToLogin() throws Exception {
        mockMvc.perform(get("/"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrlPattern("**/login"));

        mockMvc.perform(get("/api/security/summary"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrlPattern("**/login"));

        mockMvc.perform(get("/blocking"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrlPattern("**/login"));
    }

    @Test
    void loginPageIsAccessible() throws Exception {
        mockMvc.perform(get("/login"))
            .andExpect(status().isOk());
    }

    @Test
    @WithMockUser(username = "auditor", roles = {"AUDITOR", "ADMIN"})
    void authenticatedUserCanRenderPagesAndConsumeSecurityRestApis() throws Exception {
        mockMvc.perform(get("/")).andExpect(status().isOk());
        mockMvc.perform(get("/dashboard")).andExpect(status().isOk());
        mockMvc.perform(get("/logs")).andExpect(status().isOk());
        mockMvc.perform(get("/logs").param("outcome", "FAILED").param("q", "203.0.113.5")).andExpect(status().isOk());
        mockMvc.perform(get("/reports")).andExpect(status().isOk());
        mockMvc.perform(get("/reports/report-2026-12-05")).andExpect(status().isOk());
        mockMvc.perform(get("/blocking")).andExpect(status().isOk());
        mockMvc.perform(get("/analytics")).andExpect(status().isOk());

        mockMvc.perform(get("/api/security/summary"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.totalFailedLogins").isNumber())
            .andExpect(jsonPath("$.totalSuccessfulLogins").isNumber())
            .andExpect(jsonPath("$.suspiciousIpCount").isNumber())
            .andExpect(jsonPath("$.dryRunMode").value(true))
            .andExpect(jsonPath("$.timelineLabels").isArray());

        mockMvc.perform(get("/api/security/events").param("limit", "10"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$").isArray())
            .andExpect(jsonPath("$[0].eventType").isString())
            .andExpect(jsonPath("$[0].authMethod").isString())
            .andExpect(jsonPath("$[0].ipAddress").isString());

        mockMvc.perform(get("/api/security/suspicious-ips"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.threshold").value(5))
            .andExpect(jsonPath("$.dryRunMode").value(true))
            .andExpect(jsonPath("$.suspiciousIps").isArray())
            .andExpect(jsonPath("$.allIpSummaries").isArray());
    }

    @Test
    @WithMockUser(username = "auditor", roles = {"AUDITOR", "ADMIN"})
    void dryRunSimulationEndpointRecordsSafeEvaluationWithCsrf() throws Exception {
        mockMvc.perform(post("/blocking/simulate")
                .param("ipAddress", "203.0.113.5")
                .with(csrf()))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/blocking"));
    }
}
