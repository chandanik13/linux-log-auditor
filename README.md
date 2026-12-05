# Linux Log Analyzer and Automated Security Auditor

## Project Overview

A Linux-based security auditing project developed on AWS EC2 Ubuntu using Bash scripting.

The project analyzes authentication logs, identifies repeated failed login attempts, generates security reports, and demonstrates automated IP security checks.

## Technologies Used

- AWS EC2
- Ubuntu Linux
- Bash scripting
- SSH
- grep, awk, sort, uniq
- UFW Firewall
- Cron
- Logrotate
- ShellCheck
- Git and GitHub

## Features

### Authentication Log Analysis
- Counts failed login attempts.
- Identifies suspicious IP addresses.
- Displays successful login attempts.
- Generates daily security reports.

### Suspicious IP Detection
- Counts failed attempts by IP.
- Uses a configurable threshold.
- Ignores trusted IP addresses.

### Safe IP Blocking
- Supports dry-run mode by default.
- Checks trusted IP addresses.
- Records blocking actions.

### Automation
- Cron schedules daily reports.
- Logrotate manages old reports.
- ShellCheck checks shell scripts.

## Web Dashboard (`web/`)

A Spring Boot 3.x (Java 21) cybersecurity monitoring dashboard located in `web/` that visualizes authentication logs, suspicious IP activity, security audit reports, and dry-run IP blocking policies using sample data.

### Web Technologies
- Java 21 & Maven
- Spring Boot 3.5.7 (Spring Web, Spring Security, Thymeleaf)
- Bootstrap 5 & Chart.js

### Running the Web Dashboard Locally

```bash
cd web
# Optional: set custom local credentials (otherwise a random password is printed in startup logs)
export AUDITOR_USERNAME=auditor
export AUDITOR_PASSWORD=<your-local-password>

mvn spring-boot:run
```

On Windows PowerShell:

```powershell
cd web
$env:AUDITOR_USERNAME = "auditor"
$env:AUDITOR_PASSWORD = "<your-local-password>"
mvn spring-boot:run
```

Then open `http://localhost:8080` and sign in. Dry-run mode is enabled by default (`auditor.dry-run-mode=true`), and the web application never executes shell scripts or modifies host firewall rules.

## Project Structure

```text
log-auditor/
├── config/
│   └── sample-auth.log
├── scripts/
│   ├── analyze.sh
│   └── block.sh
├── reports/
├── web/
│   ├── pom.xml
│   └── src/
├── .gitignore
└── README.md
