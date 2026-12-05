package com.linuxlogauditor;

import com.linuxlogauditor.config.AuditorProperties;
import com.linuxlogauditor.model.AuthLogEntry;
import com.linuxlogauditor.model.LoginOutcome;
import com.linuxlogauditor.service.AuthLogService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class AuthLogServiceTest {

    @Test
    void parsesAllSupportedFailedAndSuccessfulSshEvents() {
        AuthLogService service = new AuthLogService(new AuditorProperties());

        Optional<AuthLogEntry> failedPwd = service.parseLine(
            "Dec 05 08:01:12 ubuntu sshd[1001]: Failed password for invalid user admin from 203.0.113.5 port 5001 ssh2", 1);
        assertThat(failedPwd).isPresent();
        assertThat(failedPwd.get().outcome()).isEqualTo(LoginOutcome.FAILED);
        assertThat(failedPwd.get().authMethod()).isEqualTo("password");
        assertThat(failedPwd.get().username()).isEqualTo("admin");
        assertThat(failedPwd.get().sourceIp()).isEqualTo("203.0.113.5");

        Optional<AuthLogEntry> failedKey = service.parseLine(
            "Dec 05 08:03:04 ubuntu sshd[1003]: Failed publickey for root from 198.51.100.7 port 5003 ssh2: RSA SHA256:abc", 2);
        assertThat(failedKey).isPresent();
        assertThat(failedKey.get().outcome()).isEqualTo(LoginOutcome.FAILED);
        assertThat(failedKey.get().authMethod()).isEqualTo("publickey");

        Optional<AuthLogEntry> failedKbd = service.parseLine(
            "2026-12-05T11:14:05.331000+00:00 ubuntu sshd[1071]: Failed keyboard-interactive/pam for invalid user guest from 192.0.2.88 port 5511 ssh2", 3);
        assertThat(failedKbd).isPresent();
        assertThat(failedKbd.get().outcome()).isEqualTo(LoginOutcome.FAILED);
        assertThat(failedKbd.get().authMethod()).isEqualTo("keyboard-interactive");
        assertThat(failedKbd.get().timestamp()).isEqualTo("2026-12-05T11:14:05.331000+00:00");

        Optional<AuthLogEntry> pamFail = service.parseLine(
            "Dec 05 09:16:40 ubuntu sshd[1026]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.7  user=oracle", 4);
        assertThat(pamFail).isPresent();
        assertThat(pamFail.get().outcome()).isEqualTo(LoginOutcome.FAILED);
        assertThat(pamFail.get().authMethod()).isEqualTo("pam");
        assertThat(pamFail.get().username()).isEqualTo("oracle");
        assertThat(pamFail.get().sourceIp()).isEqualTo("198.51.100.7");

        Optional<AuthLogEntry> acceptedKey = service.parseLine(
            "Dec 05 08:15:10 ubuntu sshd[1014]: Accepted publickey for ubuntu from 192.168.1.10 port 5110 ssh2", 5);
        assertThat(acceptedKey).isPresent();
        assertThat(acceptedKey.get().outcome()).isEqualTo(LoginOutcome.SUCCESS);
        assertThat(acceptedKey.get().authMethod()).isEqualTo("publickey");

        Optional<AuthLogEntry> acceptedKbd = service.parseLine(
            "Dec 05 10:22:08 ubuntu sshd[1051]: Accepted keyboard-interactive/pam for ops from 10.0.0.5 port 5412 ssh2", 6);
        assertThat(acceptedKbd).isPresent();
        assertThat(acceptedKbd.get().outcome()).isEqualTo(LoginOutcome.SUCCESS);
        assertThat(acceptedKbd.get().authMethod()).isEqualTo("keyboard-interactive");
    }

    @Test
    void doesNotTreatInvalidUserNoticeAloneAsFailedAuthentication() {
        AuthLogService service = new AuthLogService(new AuditorProperties());

        assertThat(service.parseLine(
            "Dec 05 08:00:55 ubuntu sshd[1001]: Invalid user admin from 203.0.113.5 port 5001", 1)).isEmpty();
        assertThat(service.parseLine(
            "Dec 05 08:00:56 ubuntu sshd[1001]: input_userauth_request: invalid user admin [preauth]", 2)).isEmpty();
    }

    @Test
    void handlesEmptyLogFileGracefully(@TempDir Path tempDir) throws Exception {
        Path emptyFile = tempDir.resolve("empty-auth.log");
        Files.createFile(emptyFile);

        AuditorProperties props = new AuditorProperties();
        props.getLog().setPath(emptyFile.toString());

        AuthLogService service = new AuthLogService(props);
        AuthLogService.LogReadResult result = service.readSnapshot();

        assertThat(result.emptyLog()).isTrue();
        assertThat(result.entries()).isEmpty();
    }
}
