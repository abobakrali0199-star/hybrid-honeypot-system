#!/bin/bash
LOG_FILE="/home/honeypot/honeypot-project/cowrie/logs/cowrie_text.log"
mkdir -p "$(dirname "$LOG_FILE")"
touch "$LOG_FILE"
exec docker logs -f --since 0s cowrie >> "$LOG_FILE" 2>&1
