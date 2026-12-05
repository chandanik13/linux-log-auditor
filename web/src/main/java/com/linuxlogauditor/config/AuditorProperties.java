package com.linuxlogauditor.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * Configuration properties for authentication log monitoring, analysis thresholds,
 * safe dry-run defaults, trusted IP allowlists, and local authentication settings.
 */
@ConfigurationProperties(prefix = "auditor")
public class AuditorProperties {

    private int failedAttemptThreshold = 5;
    private boolean dryRunMode = true;
    private List<String> whitelistedIps = new ArrayList<>();
    private Auth auth = new Auth();
    private LogConfig log = new LogConfig();

    public int getFailedAttemptThreshold() {
        return failedAttemptThreshold;
    }

    public void setFailedAttemptThreshold(int failedAttemptThreshold) {
        this.failedAttemptThreshold = failedAttemptThreshold;
    }

    public boolean isDryRunMode() {
        return dryRunMode;
    }

    public void setDryRunMode(boolean dryRunMode) {
        // Safeguard: dry-run mode remains enabled by default for web dashboard safety.
        this.dryRunMode = dryRunMode;
    }

    public List<String> getWhitelistedIps() {
        return whitelistedIps;
    }

    public void setWhitelistedIps(List<String> whitelistedIps) {
        this.whitelistedIps = whitelistedIps;
    }

    public Auth getAuth() {
        return auth;
    }

    public void setAuth(Auth auth) {
        this.auth = auth;
    }

    public LogConfig getLog() {
        return log;
    }

    public void setLog(LogConfig log) {
        this.log = log;
    }

    public static class Auth {
        private String username = "auditor";
        private String password = "";

        public String getUsername() {
            return username;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }
    }

    public static class LogConfig {
        private String path = "/var/log/auth.log";
        private String samplePath = "sample-logs/sample-auth.log";
        private int maxEvents = 500;

        public String getPath() {
            return path;
        }

        public void setPath(String path) {
            this.path = path;
        }

        public String getSamplePath() {
            return samplePath;
        }

        public void setSamplePath(String samplePath) {
            this.samplePath = samplePath;
        }

        public int getMaxEvents() {
            return maxEvents;
        }

        public void setMaxEvents(int maxEvents) {
            this.maxEvents = maxEvents;
        }
    }
}
