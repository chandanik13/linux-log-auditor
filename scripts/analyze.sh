#!/bin/bash

# Location of the log file
LOG="${1:-/var/log/auth.log}"

# Find the main project folder
BASE="$(dirname "$(dirname "$(readlink -f "$0")")")"

# Report file location
REPORT="$BASE/reports/report-$(date +%F).txt"

{
    echo "===== LINUX SECURITY REPORT ====="
    echo "Date: $(date)"
    echo ""

    echo "Total Failed Logins:"
    grep -c "Failed password" "$LOG"

    echo ""
    echo "Top Attacking IPs:"

    grep "Failed password" "$LOG" |
    awk '{print $(NF-3)}' |
    sort |
    uniq -c |
    sort -nr |
    head -10

    echo ""
    echo "Last 5 Successful Logins:"
    grep "Accepted" "$LOG" | tail -5

} > "$REPORT"

cat "$REPORT"

echo ""
echo "Report generated successfully!"
