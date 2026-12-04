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

## Project Structure

```text
log-auditor/
├── config/
│   └── sample-auth.log
├── scripts/
│   ├── analyze.sh
│   └── block.sh
├── reports/
├── .gitignore
└── README.md
