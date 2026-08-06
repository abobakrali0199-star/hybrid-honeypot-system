#!/bin/bash
LOG_FILE="/home/honeypot/honeypot-project/opencanary-logs-text/opencanary_text.log"
mkdir -p "$(dirname "$LOG_FILE")"
touch "$LOG_FILE"
exec docker logs -f --since 0s opencanary >> "$LOG_FILE" 2>&1
