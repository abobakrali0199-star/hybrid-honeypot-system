"""
HONEYPOT LOG COLLECTOR - 3 ATTACK TYPES
=========================================
1. brute_force  (Cowrie text - login attempts)
2. shell_command (Cowrie text - CMD: lines after successful login)
3. recon        (OpenCanary JSON - port scan / connection attempts)
"""

import re
import json
import sqlite3
import os
import time
from datetime import datetime

DB_PATH = "/app/db/attacks.db"
COWRIE_LOG = "/var/log/cowrie/cowrie_text.log"
OPENCANARY_LOG = "/var/log/opencanary_text/opencanary_text.log"

active_sessions = {}

SERVICE_MAP = {21: 'FTP', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 3306: 'MySQL'}

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def insert_brute_force(ip, username, password, success):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO honeypot_logs 
            (source_honeypot, attack_type, attacker_ip, target_port, service_name, 
             timestamp, tried_username, password_tried, success)
            VALUES ('cowrie', 'brute_force', ?, 22, 'SSH', ?, ?, ?, ?)
        """, (ip, datetime.utcnow().isoformat(), username, password, success))
        log_id = cur.lastrowid

        shell_session_id = None
        if success:
            cur.execute("""
                INSERT INTO shell_sessions 
                (log_id, attacker_ip, username_used, shell_type, start_time)
                VALUES (?, ?, ?, 'bash', ?)
            """, (log_id, ip, username, datetime.utcnow().isoformat()))
            shell_session_id = cur.lastrowid

        conn.commit()
        conn.close()
        return log_id, shell_session_id
    except Exception as e:
        print(f"[ERROR] insert_brute_force: {e}")
        return None, None

def insert_command(shell_session_id, command_text):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO commands_log (shell_session_id, command_text, timestamp)
            VALUES (?, ?, ?)
        """, (shell_session_id, command_text, datetime.utcnow().isoformat()))
        cur.execute("""
            UPDATE shell_sessions SET end_time = ? WHERE session_id = ?
        """, (datetime.utcnow().isoformat(), shell_session_id))

        cur.execute("""
            SELECT attacker_ip FROM shell_sessions WHERE session_id = ?
        """, (shell_session_id,))
        row = cur.fetchone()
        ip = row['attacker_ip'] if row else 'unknown'

        cur.execute("""
            INSERT INTO honeypot_logs 
            (source_honeypot, attack_type, attacker_ip, target_port, service_name, 
             timestamp, command_text, success)
            VALUES ('cowrie', 'shell_command', ?, 22, 'SSH', ?, ?, 1)
        """, (ip, datetime.utcnow().isoformat(), command_text))

        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"[ERROR] insert_command: {e}")
        return False

def find_fallback_session(ip):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            SELECT session_id FROM shell_sessions 
            WHERE attacker_ip = ? ORDER BY session_id DESC LIMIT 1
        """, (ip,))
        row = cur.fetchone()
        conn.close()
        return row['session_id'] if row else None
    except Exception as e:
        print(f"[ERROR] find_fallback_session: {e}")
        return None

def insert_recon(ip, port):
    try:
        conn = get_db()
        cur = conn.cursor()
        service = SERVICE_MAP.get(port, f'Port_{port}')
        cur.execute("""
            INSERT INTO honeypot_logs 
            (source_honeypot, attack_type, attacker_ip, target_port, service_name, timestamp, success)
            VALUES ('opencanary', 'recon', ?, ?, ?, ?, 0)
        """, (ip, port, service, datetime.utcnow().isoformat()))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"[ERROR] insert_recon: {e}")
        return False

def process_cowrie_line(line):
    if 'login attempt' in line:
        ip_match = re.search(r'\[HoneyPotSSHTransport,(\d+),([\d.]+)\]', line)
        creds_match = re.search(r"\[b'([^']*)'/b'([^']*)'\]", line)
        if ip_match and creds_match:
            session_num = ip_match.group(1)
            ip = ip_match.group(2)
            username = creds_match.group(1)
            password = creds_match.group(2)
            success = 1 if 'succeeded' in line else 0

            log_id, shell_session_id = insert_brute_force(ip, username, password, success)
            status = "✓ SUCCESS" if success else "✗ FAILED"
            print(f"[{status}] {ip} | {username}:{password}")

            if success and shell_session_id:
                active_sessions[(ip, session_num)] = shell_session_id
                print(f"    [🐚] Shell session opened: {shell_session_id}")
        return

    if 'CMD:' in line:
        cmd_match = re.search(r'HoneyPotSSHTransport,(\d+),([\d.]+)\]\s*CMD:\s*(.+)$', line)
        if cmd_match:
            session_num = cmd_match.group(1)
            ip = cmd_match.group(2)
            command_text = cmd_match.group(3).strip()

            shell_session_id = active_sessions.get((ip, session_num))
            if not shell_session_id:
                shell_session_id = find_fallback_session(ip)

            if shell_session_id:
                if insert_command(shell_session_id, command_text):
                    print(f"    [⌨] Command captured: {ip} -> {command_text}")
            else:
                print(f"    [!] CMD line found but no shell session for {ip}: {command_text}")
        else:
            print(f"[DEBUG] CMD line did not match pattern: {line.strip()[:100]}")

def process_opencanary_line(line):
    try:
        data = json.loads(line.strip())
    except (json.JSONDecodeError, ValueError):
        return

    ip = data.get('src_host')
    port = data.get('dst_port')

    if ip and port:
        if insert_recon(ip, port):
            print(f"[🔍 RECON] {ip} -> port {port}")

def collect_logs():
    print("\n[*] LOG COLLECTOR STARTING (3 ATTACK TYPES)...")
    print(f"[*] Cowrie: {COWRIE_LOG}")
    print(f"[*] OpenCanary: {OPENCANARY_LOG}\n")

    cowrie_pos = 0
    opencanary_pos = 0

    while True:
        try:
            if os.path.exists(COWRIE_LOG):
                with open(COWRIE_LOG, 'r') as f:
                    f.seek(cowrie_pos)
                    lines = f.readlines()
                    cowrie_pos = f.tell()
                for line in lines:
                    process_cowrie_line(line)

            if os.path.exists(OPENCANARY_LOG):
                with open(OPENCANARY_LOG, 'r') as f:
                    f.seek(opencanary_pos)
                    lines = f.readlines()
                    opencanary_pos = f.tell()
                for line in lines:
                    process_opencanary_line(line)

            time.sleep(1)

        except Exception as e:
            print(f"[ERROR] collect_logs: {e}")
            time.sleep(2)

if __name__ == '__main__':
    collect_logs()
