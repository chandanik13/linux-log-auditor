package com.linuxlogauditor;

import com.linuxlogauditor.config.AuditorProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Entry point for the Linux Log Auditor Web Dashboard application.
 */
@SpringBootApplication
@EnableConfigurationProperties(AuditorProperties.class)
public class LinuxLogAuditorApplication {

    public static void main(String[] args) {
        SpringApplication.run(LinuxLogAuditorApplication.class, args);
    }
}
