package com.linuxlogauditor.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Spring Security configuration protecting dashboard routes, enforcing CSRF protection,
 * setting browser security headers, and avoiding hardcoded credentials.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/css/**", "/js/**", "/error").permitAll()
                .anyRequest().authenticated()
            )
            .formLogin(form -> form
                .loginPage("/login")
                .defaultSuccessUrl("/", true)
                .permitAll()
            )
            .logout(logout -> logout
                .logoutSuccessUrl("/login?logout")
                .permitAll()
            )
            .headers(headers -> headers
                .frameOptions(frame -> frame.sameOrigin())
                .referrerPolicy(referrer -> referrer
                    .policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
                .contentSecurityPolicy(csp -> csp
                    .policyDirectives(
                        "default-src 'self'; " +
                        "script-src 'self' https://cdn.jsdelivr.net; " +
                        "style-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com; " +
                        "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; " +
                        "img-src 'self' data:; " +
                        "connect-src 'self';"
                    ))
            );

        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public UserDetailsService userDetailsService(AuditorProperties properties, PasswordEncoder passwordEncoder) {
        String configuredUsername = properties.getAuth().getUsername();
        String username = (configuredUsername == null || configuredUsername.isBlank())
            ? "auditor"
            : configuredUsername.trim();

        String configuredPassword = properties.getAuth().getPassword();
        String rawPassword;
        if (configuredPassword == null || configuredPassword.isBlank()) {
            rawPassword = generateLocalPassword();
            log.info("=================================================================");
            log.info("Generated local dashboard password for user '{}': {}", username, rawPassword);
            log.info("Tip: Set AUDITOR_USERNAME and AUDITOR_PASSWORD env vars to customize.");
            log.info("=================================================================");
        } else {
            rawPassword = configuredPassword;
        }

        UserDetails user = User.builder()
            .username(username)
            .password(passwordEncoder.encode(rawPassword))
            .roles("AUDITOR", "ADMIN")
            .build();

        return new InMemoryUserDetailsManager(user);
    }

    private String generateLocalPassword() {
        byte[] bytes = new byte[18];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
