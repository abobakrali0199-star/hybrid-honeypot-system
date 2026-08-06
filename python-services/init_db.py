"""
INITIALIZE DATABASE
===================
ينشئ الـ database و كل الـ tables من الصفر
"""

import sqlite3
from datetime import datetime

DB_PATH = "/app/db/attacks.db"

def init_db():
    """Create all tables"""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    
    print("[*] Creating tables...")
    
    # Users table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            user_role TEXT CHECK(user_role IN ('security_admin', 'soc_analyst')),
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    print("[✓] users table created")
    
    # Sessions table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            session_token TEXT UNIQUE NOT NULL,
            created_at DATETIME,
            expires_at DATETIME,
            is_active BOOLEAN DEFAULT 1,
            FOREIGN KEY(user_id) REFERENCES users(user_id)
        )
    """)
    print("[✓] sessions table created")
    
    # Main honeypot_logs table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS honeypot_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_honeypot TEXT,
            attack_type TEXT,
            attacker_ip TEXT,
            target_port INTEGER,
            service_name TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            scanned_ports TEXT,
            tried_username TEXT,
            password_tried TEXT,
            command_text TEXT,
            success BOOLEAN DEFAULT 0,
            is_aggregated BOOLEAN DEFAULT 0
        )
    """)
    print("[✓] honeypot_logs table created")
    
    # Shell sessions
    cur.execute("""
        CREATE TABLE IF NOT EXISTS shell_sessions (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            log_id INTEGER NOT NULL,
            attacker_ip TEXT,
            username_used TEXT,
            shell_type TEXT,
            session_duration INTEGER,
            start_time DATETIME,
            end_time DATETIME,
            FOREIGN KEY(log_id) REFERENCES honeypot_logs(log_id)
        )
    """)
    print("[✓] shell_sessions table created")
    
    # Commands log
    cur.execute("""
        CREATE TABLE IF NOT EXISTS commands_log (
            command_id INTEGER PRIMARY KEY AUTOINCREMENT,
            shell_session_id INTEGER NOT NULL,
            command_text TEXT,
            command_output TEXT,
            execution_time FLOAT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(shell_session_id) REFERENCES shell_sessions(session_id)
        )
    """)
    print("[✓] commands_log table created")
    
    # Aggregation windows
    cur.execute("""
        CREATE TABLE IF NOT EXISTS aggregation_windows (
            window_id INTEGER PRIMARY KEY AUTOINCREMENT,
            window_start_time DATETIME,
            window_end_time DATETIME,
            attacker_ip TEXT,
            attack_count INTEGER,
            unique_ports TEXT,
            triggered_alert BOOLEAN DEFAULT 0
        )
    """)
    print("[✓] aggregation_windows table created")
    
    # Alerts table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            log_reference INTEGER NOT NULL,
            alert_status TEXT,
            telegram_chat_id TEXT,
            message_text TEXT,
            threshold_exceeded BOOLEAN DEFAULT 0,
            triggered_at DATETIME,
            sent_at DATETIME,
            FOREIGN KEY(log_reference) REFERENCES honeypot_logs(log_id)
        )
    """)
    print("[✓] alerts table created")
    
    conn.commit()
    conn.close()
    
    print("\n[✓✓✓] DATABASE INITIALIZED SUCCESSFULLY! ✓✓✓\n")

if __name__ == '__main__':
    init_db()
