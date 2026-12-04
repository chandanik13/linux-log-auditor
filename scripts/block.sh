#!/bin/bash

# Find project folder
BASE="$(dirname "$(dirname "$(readlink -f "$0")")")"

# Maximum allowed failed attempts
THRESHOLD=5

# Configuration files
WHITELIST="$BASE/config/whitelist.txt"
BLOCKLOG="$BASE/reports/blocked.log"

# Safe mode by default
DRY_RUN="${DRY_RUN:-yes}"

# Create files if they do not exist
touch "$WHITELIST" "$BLOCKLOG"

# Read sample log or recent SSH logs
if [ -n "${1:-}" ]; then
    SOURCE="$(cat "$1")"
else
    SOURCE="$(journalctl --since "15 minutes ago" _COMM=sshd --no-pager -o cat)"
fi

# Find IP addresses and count failed attempts
printf '%s\n' "$SOURCE" |
grep "Failed password" |
awk '{print $(NF-3)}' |
sort |
uniq -c |
while read -r count ip
do
    # Ignore IPs below threshold
    [ "$count" -lt "$THRESHOLD" ] && continue

    # Ignore trusted IPs
    grep -qxF "$ip" "$WHITELIST" && continue

    # Avoid processing already blocked IPs
    grep -qF "BLOCKED $ip " "$BLOCKLOG" && continue

    if [ "$DRY_RUN" = "no" ]; then
        ufw deny from "$ip"
        echo "$(date) BLOCKED $ip ($count failed attempts)" >> "$BLOCKLOG"
        echo "Blocked $ip"
    else
        echo "DRY RUN: Would block $ip ($count attempts)"
    fi
done
