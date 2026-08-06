"""
HONEYPOT ALERT SERVICE - MULTI ATTACK TYPE
============================================
"""

import sqlite3
import requests
import time
import os
from datetime import datetime

TELEGRAM_BOT_TOKEN = os.getenv('TELEGRAM_BOT_TOKEN', 'PLACEHOLDER')
TELEGRAM_CHAT_ID = os.getenv('TELEGRAM_CHAT_ID', 'PLACEHOLDER')
TELEGRAM_URL = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"

BRUTE_FORCE_THRESHOLD = 5
PORT_SCAN_THRESHOLD = 10
ALERT_COOLDOWN = 300

DB_PATH = "/app/db/attacks.db"
last_alerts = {}

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def count_attacks(ip, attack_type):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "SELECT COUNT(*) as cnt FROM honeypot_logs WHERE attacker_ip = ? AND attack_type = ?",
            (ip, attack_type)
        )
        result = cur.fetchone()
        conn.close()
        return result['cnt'] if result else 0
    except Exception as e:
        print(f"[ERROR] count_attacks: {e}")
        return 0

def send_telegram(message):
    try:
        payload = {'chat_id': TELEGRAM_CHAT_ID, 'text': message, 'parse_mode': 'HTML'}
        response = requests.post(TELEGRAM_URL, json=payload, timeout=10)
        if response.status_code == 200:
            print(f"[✓✓✓] TELEGRAM SENT! ✓✓✓")
            return True
        else:
            print(f"[✗] Telegram error: {response.status_code} - {response.text}")
            return False
    except Exception as e:
        print(f"[ERROR] send_telegram: {e}")
        return False

def save_alert(log_id, ip, message):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO alerts (log_reference, alert_status, telegram_chat_id, message_text, threshold_exceeded, triggered_at)
            VALUES (?, 'sent', ?, ?, 1, ?)
        """, (log_id, TELEGRAM_CHAT_ID, message, datetime.utcnow().isoformat()))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[ERROR] save_alert: {e}")

def check_and_alert(log):
    try:
        ip = log['attacker_ip']
        attack_type = log['attack_type']
        log_id = log['log_id']

        if attack_type not in ('brute_force', 'recon'):
            return

        threshold = BRUTE_FORCE_THRESHOLD if attack_type == 'brute_force' else PORT_SCAN_THRESHOLD
        key = (ip, attack_type)

        count = count_attacks(ip, attack_type)
        print(f"[→] {attack_type} from {ip}: {count}/{threshold}")

        if count < threshold:
            return

        current_time = time.time()
        if key in last_alerts and (current_time - last_alerts[key]) < ALERT_COOLDOWN:
            print(f"[⏱] Cooldown active for {key}")
            return

        print(f"[⚠⚠⚠] THRESHOLD EXCEEDED! {attack_type}: {count} >= {threshold}")

        label = "BRUTE FORCE" if attack_type == 'brute_force' else "PORT SCAN / RECON"
        message = f"""<b>🚨 {label} ALERT 🚨</b>

<b>Attacker IP:</b> <code>{ip}</code>
<b>Attack Type:</b> {attack_type.upper()}
<b>Total Events:</b> {count}
<b>Threshold:</b> {threshold}
<b>Timestamp:</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC
<b>Log ID:</b> {log_id}"""

        if send_telegram(message):
            save_alert(log_id, ip, message)
            last_alerts[key] = current_time
            print(f"[✓] Alert processed for {key}")

    except Exception as e:
        print(f"[ERROR] check_and_alert: {e}")

def monitor():
    print("\n╔════════════════════════════════════════════════════════╗")
    print("║  ALERT SERVICE - MULTI ATTACK TYPE                    ║")
    print("╚════════════════════════════════════════════════════════╝")
    print(f"[*] Bot Token: {TELEGRAM_BOT_TOKEN[:25]}...")
    print(f"[*] Chat ID: {TELEGRAM_CHAT_ID}")
    print(f"[*] Brute Force Threshold: {BRUTE_FORCE_THRESHOLD}")
    print(f"[*] Recon Threshold: {PORT_SCAN_THRESHOLD}")
    print("[*] Monitoring...\n")

    last_id = 0
    while True:
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT * FROM honeypot_logs WHERE log_id > ? ORDER BY log_id ASC", (last_id,))
            logs = cur.fetchall()
            conn.close()

            for log in logs:
                check_and_alert(dict(log))
                last_id = log['log_id']

            time.sleep(2)
        except Exception as e:
            print(f"[ERROR] Main loop: {e}")
            time.sleep(5)

if __name__ == '__main__':
    monitor()
