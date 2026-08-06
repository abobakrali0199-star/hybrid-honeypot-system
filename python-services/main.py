"""
MAIN ENTRY POINT
================
يشغّل الـ log collector و alert service في threads منفصلة
"""

import os
import sys
import threading
import time

from log_collector import collect_logs
from alert_service import monitor

def main():
    print("\n")
    print("╔═══════════════════════════════════════════════════════════════╗")
    print("║  HONEYPOT SECURITY SYSTEM - SERVICES                         ║")
    print("║  Log Collection + Alert Engine                              ║")
    print("╚═══════════════════════════════════════════════════════════════╝")
    print()
    
    # Thread 1: Log Collector
    print("[*] Starting Log Collector...")
    log_thread = threading.Thread(target=collect_logs, daemon=True)
    log_thread.start()
    print("[✓] Log Collector started\n")
    
    time.sleep(1)
    
    # Thread 2: Alert Service
    print("[*] Starting Alert Service...")
    alert_thread = threading.Thread(target=monitor, daemon=True)
    alert_thread.start()
    print("[✓] Alert Service started\n")
    
    print("═" * 63)
    print("[✓] ALL SERVICES RUNNING")
    print("═" * 63)
    print()
    
    # Keep main thread alive
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
        sys.exit(0)

if __name__ == '__main__':
    main()
