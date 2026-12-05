package com.linuxlogauditor.service;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.model.AuthLogEntry;
import com.linuxlogauditor.model.LoginOutcome;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads and parses Linux SSH authentication logs in strictly read-only mode.
 * Supports /var/log/auth.log on Linux and configurable sample logs for Windows local development.
 */
@Service
public class AuthLogService {

    private static final Logger log = LoggerFactory.getLogger(AuthLogService.class);
    private static final String DEFAULT_LINUX_AUTH_LOG = "/var/log/auth.log";
    private static final DateTimeFormatter ISO_DISPLAY =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    // Classic syslog prefix: "Dec 05 08:01:12 host sshd[1001]: message"
    // ISO-8601 rsyslog prefix: "2026-12-05T11:12:44.112000+00:00 host sshd[1070]: message"
    private static final Pattern SYSLOG_LINE_PATTERN = Pattern.compile(
        "^((?:[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})|(?:\\d{4}-\\d{2}-\\d{2}T\\S+))\\s+(\\S+)\\s+([^:\\s]+)(?:\\[\\d+\\])?:\\s+(.*)$"
    );

    // Failed / Accepted SSH authentication patterns
    private static final Pattern FAILED_SSH_PATTERN = Pattern.compile(
        "^Failed\\s+(password|publickey|keyboard-interactive(?:/pam)?|none|[a-zA-Z0-9_-]+)\\s+for\\s+(?:invalid user\\s+)?(\\S+)\\s+from\\s+(\\S+)\\s+port\\s+(\\d+).*$"
    );

    private static final Pattern ACCEPTED_SSH_PATTERN = Pattern.compile(
        "^Accepted\\s+(password|publickey|keyboard-interactive(?:/pam)?|[a-zA-Z0-9_-]+)\\s+for\\s+(\\S+)\\s+from\\s+(\\S+)\\s+port\\s+(\\d+).*$"
    );

    private static final Pattern MAX_ATTEMPTS_PATTERN = Pattern.compile(
        "^Maximum authentication attempts exceeded for\\s+(?:invalid user\\s+)?(\\S+)\\s+from\\s+(\\S+)\\s+port\\s+(\\d+).*$"
    );

    private static final Pattern PAM_ERROR_PATTERN = Pattern.compile(
        "^(?:error:\\s*)?PAM:\\s+Authentication failure for\\s+(?:(?:illegal|invalid) user\\s+)?(\\S+)\\s+from\\s+(\\S+).*$"
    );

    private static final Pattern PAM_UNIX_PATTERN = Pattern.compile(
        "^pam_unix\\(sshd:auth\\):\\s+authentication failure;.*\\brhost=([^\\s]+)(?:.*\\buser=([^\\s]+))?.*$"
    );

    // Standalone "Invalid user ..." lines must NOT be counted as confirmed authentication failures.
    private static final Pattern INVALID_USER_NOTICE_PATTERN = Pattern.compile(
        "^(?:Invalid user\\s+\\S+\\s+from\\s+\\S+|input_userauth_request:\\s+invalid user\\s+\\S+).*$"
    );

    private final AuditorProperties properties;

    public AuthLogService(AuditorProperties properties) {
        this.properties = properties;
    }

    /**
     * Snapshot of parsed SSH authentication events and read-only source status.
     */
    public record LogReadResult(
        List<AuthLogEntry> entries,
        String sourceType,
        String statusMessage,
        boolean emptyLog,
        String readAt
    ) {
    }

    public List<AuthLogEntry> readAuthEvents() {
        return readSnapshot().entries();
    }

    public LogReadResult readSnapshot() {
        String now = ISO_DISPLAY.format(Instant.now());
        Optional<ResolvedSource> resolved = resolveConfiguredLogSource();

        if (resolved.isEmpty()) {
            return new LogReadResult(
                List.of(),
                isLinuxOs() ? "LINUX_AUTH_LOG" : "LOCAL_SAMPLE_LOG",
                "Configured authentication log file is unavailable or unreadable; waiting for log data.",
                true,
                now
            );
        }

        ResolvedSource source = resolved.get();
        List<AuthLogEntry> parsed = new ArrayList<>();
        try (BufferedReader reader = openReadOnlyReader(source)) {
            String line;
            long id = 1;
            while ((line = reader.readLine()) != null) {
                Optional<AuthLogEntry> entry = parseLine(line, id);
                if (entry.isPresent()) {
                    parsed.add(entry.get());
                    id++;
                }
            }
        } catch (IOException ex) {
            log.warn("Unable to read configured authentication log source ({}): {}", source.sourceType(), ex.getMessage());
            return new LogReadResult(
                List.of(),
                source.sourceType(),
                "Unable to read authentication log source safely; check file permissions.",
                true,
                now
            );
        }

        int maxEvents = Math.max(1, properties.getLog().getMaxEvents());
        if (parsed.size() > maxEvents) {
            parsed = new ArrayList<>(parsed.subList(parsed.size() - maxEvents, parsed.size()));
        }

        boolean empty = parsed.isEmpty();
        String statusMsg = empty
            ? "Authentication log is readable but contains no SSH authentication events yet."
            : String.format("Monitoring %d SSH authentication events (%s).", parsed.size(), source.displayLabel());

        return new LogReadResult(List.copyOf(parsed), source.sourceType(), statusMsg, empty, now);
    }

    /**
     * Parses a single log line into an AuthLogEntry if it represents a confirmed
     * SSH failed or successful authentication event.
     */
    public Optional<AuthLogEntry> parseLine(String line, long id) {
        if (line == null || line.isBlank()) {
            return Optional.empty();
        }

        Matcher headerMatcher = SYSLOG_LINE_PATTERN.matcher(line.trim());
        if (!headerMatcher.matches()) {
            return Optional.empty();
        }

        String timestamp = headerMatcher.group(1);
        String host = headerMatcher.group(2);
        String service = headerMatcher.group(3);
        String message = headerMatcher.group(4).trim();

        if (!service.toLowerCase(Locale.ROOT).startsWith("sshd")) {
            return Optional.empty();
        }

        // Explicitly ignore standalone "Invalid user ..." lines without an auth failure outcome.
        if (INVALID_USER_NOTICE_PATTERN.matcher(message).matches()) {
            return Optional.empty();
        }

        Matcher failedMatcher = FAILED_SSH_PATTERN.matcher(message);
        if (failedMatcher.matches()) {
            String method = normalizeMethod(failedMatcher.group(1));
            String username = sanitizeField(failedMatcher.group(2), "unknown");
            String ip = sanitizeField(failedMatcher.group(3), "unknown");
            int port = parsePort(failedMatcher.group(4));
            return Optional.of(new AuthLogEntry(
                id, timestamp, host, service, LoginOutcome.FAILED,
                "Failed " + method, method, username, ip, port, line
            ));
        }

        Matcher acceptedMatcher = ACCEPTED_SSH_PATTERN.matcher(message);
        if (acceptedMatcher.matches()) {
            String method = normalizeMethod(acceptedMatcher.group(1));
            String username = sanitizeField(acceptedMatcher.group(2), "unknown");
            String ip = sanitizeField(acceptedMatcher.group(3), "unknown");
            int port = parsePort(acceptedMatcher.group(4));
            return Optional.of(new AuthLogEntry(
                id, timestamp, host, service, LoginOutcome.SUCCESS,
                "Accepted " + method, method, username, ip, port, line
            ));
        }

        Matcher maxAttemptsMatcher = MAX_ATTEMPTS_PATTERN.matcher(message);
        if (maxAttemptsMatcher.matches()) {
            String username = sanitizeField(maxAttemptsMatcher.group(1), "unknown");
            String ip = sanitizeField(maxAttemptsMatcher.group(2), "unknown");
            int port = parsePort(maxAttemptsMatcher.group(3));
            return Optional.of(new AuthLogEntry(
                id, timestamp, host, service, LoginOutcome.FAILED,
                "Max auth attempts exceeded", "ssh-auth", username, ip, port, line
            ));
        }

        Matcher pamErrorMatcher = PAM_ERROR_PATTERN.matcher(message);
        if (pamErrorMatcher.matches()) {
            String username = sanitizeField(pamErrorMatcher.group(1), "unknown");
            String ip = sanitizeField(pamErrorMatcher.group(2), "unknown");
            return Optional.of(new AuthLogEntry(
                id, timestamp, host, service, LoginOutcome.FAILED,
                "PAM authentication failure", "pam", username, ip, 0, line
            ));
        }

        Matcher pamUnixMatcher = PAM_UNIX_PATTERN.matcher(message);
        if (pamUnixMatcher.matches()) {
            String ip = sanitizeField(pamUnixMatcher.group(1), "unknown");
            String username = sanitizeField(pamUnixMatcher.group(2), "unknown");
            return Optional.of(new AuthLogEntry(
                id, timestamp, host, service, LoginOutcome.FAILED,
                "PAM authentication failure", "pam", username, ip, 0, line
            ));
        }

        return Optional.empty();
    }

    private Optional<ResolvedSource> resolveConfiguredLogSource() {
        String configuredPath = properties.getLog().getPath();
        boolean linux = isLinuxOs();

        // If running on Linux, prefer configured path (default /var/log/auth.log).
        // Also allow explicit custom file overrides on any OS when readable.
        if (configuredPath != null && !configuredPath.isBlank()) {
            boolean isDefaultLinuxPath = DEFAULT_LINUX_AUTH_LOG.equals(configuredPath.trim());
            if (linux || !isDefaultLinuxPath) {
                Path target = Paths.get(configuredPath.trim());
                if (Files.isRegularFile(target) && Files.isReadable(target)) {
                    return Optional.of(new ResolvedSource(target, null, "LINUX_AUTH_LOG", "Live Linux auth.log"));
                }
                if (linux && isDefaultLinuxPath) {
                    log.warn("Default Linux log {} is missing or unreadable; checking sample log fallback.", DEFAULT_LINUX_AUTH_LOG);
                }
            }
        }

        // Local Windows development / fallback sample log file (read-only).
        String samplePathStr = properties.getLog().getSamplePath();
        if (samplePathStr != null && !samplePathStr.isBlank()) {
            Path direct = Paths.get(samplePathStr.trim());
            if (Files.isRegularFile(direct) && Files.isReadable(direct)) {
                return Optional.of(new ResolvedSource(direct, null, "LOCAL_SAMPLE_LOG", "Local sample auth log"));
            }
            Path underWeb = Paths.get("web").resolve(samplePathStr.trim());
            if (Files.isRegularFile(underWeb) && Files.isReadable(underWeb)) {
                return Optional.of(new ResolvedSource(underWeb, null, "LOCAL_SAMPLE_LOG", "Local sample auth log"));
            }
        }

        ClassPathResource classpathSample = new ClassPathResource("sample-auth.log");
        if (classpathSample.exists() && classpathSample.isReadable()) {
            return Optional.of(new ResolvedSource(null, classpathSample, "LOCAL_SAMPLE_LOG", "Bundled sample auth log"));
        }

        return Optional.empty();
    }

    private BufferedReader openReadOnlyReader(ResolvedSource source) throws IOException {
        if (source.filePath() != null) {
            FileChannel channel = FileChannel.open(source.filePath(), StandardOpenOption.READ);
            return new BufferedReader(Channels.newReader(channel, StandardCharsets.UTF_8));
        }
        return new BufferedReader(new InputStreamReader(source.classpathResource().getInputStream(), StandardCharsets.UTF_8));
    }

    private boolean isLinuxOs() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("nix") || os.contains("nux") || os.contains("aix");
    }

    private String normalizeMethod(String rawMethod) {
        if (rawMethod == null) {
            return "unknown";
        }
        String lower = rawMethod.toLowerCase(Locale.ROOT);
        if (lower.startsWith("keyboard-interactive")) {
            return "keyboard-interactive";
        }
        return lower;
    }

    private String sanitizeField(String value, String fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        return value.trim();
    }

    private int parsePort(String portText) {
        try {
            return Integer.parseInt(portText);
        } catch (NumberFormatException ex) {
            return 0;
        }
    }

    private record ResolvedSource(
        Path filePath,
        ClassPathResource classpathResource,
        String sourceType,
        String displayLabel
    ) {
    }
}
