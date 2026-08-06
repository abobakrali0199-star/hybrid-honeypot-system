"""
init_db.py — Hybrid Honeypot System (Reduced Scope)
Bank of Khartoum Simulation — Database Initialization
Matches the finalized ERD (honeypot_logs as central table)
"""
import sqlite3
from werkzeug.security import generate_password_hash
from datetime import datetime

DB_PATH = "/app/db/attacks.db"

def init_database():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("PRAGMA foreign_keys = ON;")

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        username VARCHAR(50) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        user_role VARCHAR(20) NOT NULL CHECK(user_role IN ('security_admin', 'soc_analyst')),
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS sessions (
        session_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        session_token VARCHAR(255) NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        expires_at DATETIME NOT NULL,
        is_active BOOLEAN DEFAULT 1,
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS honeypot_logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_honeypot VARCHAR(50) NOT NULL,
        attack_type VARCHAR(50) NOT NULL,
        attacker_ip VARCHAR(45) NOT NULL,
        target_port INTEGER,
        service_name VARCHAR(50),
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        scanned_ports TEXT,
        tried_username VARCHAR(100),
        password_tried VARCHAR(100),
        command_text TEXT,
        success BOOLEAN DEFAULT 0,
        is_aggregated BOOLEAN DEFAULT 0
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS shell_sessions (
        session_id INTEGER PRIMARY KEY AUTOINCREMENT,
        log_id INTEGER NOT NULL,
        attacker_ip VARCHAR(45) NOT NULL,
        username_used VARCHAR(100),
        shell_type VARCHAR(20),
        session_duration INTEGER,
        start_time DATETIME,
        end_time DATETIME,
        FOREIGN KEY (log_id) REFERENCES honeypot_logs(log_id) ON DELETE CASCADE
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS commands_log (
        command_id INTEGER PRIMARY KEY AUTOINCREMENT,
        shell_session_id INTEGER NOT NULL,
        command_text TEXT NOT NULL,
        command_output TEXT,
        execution_time FLOAT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (shell_session_id) REFERENCES shell_sessions(session_id) ON DELETE CASCADE
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS aggregation_windows (
        window_id INTEGER PRIMARY KEY AUTOINCREMENT,
        window_start_time DATETIME NOT NULL,
        window_end_time DATETIME NOT NULL,
        attacker_ip VARCHAR(45) NOT NULL,
        attack_count INTEGER DEFAULT 0,
        unique_ports TEXT,
        triggered_alert BOOLEAN DEFAULT 0
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
        log_reference INTEGER,
        alert_status VARCHAR(20) DEFAULT 'pending',
        telegram_chat_id VARCHAR(50),
        message_text TEXT,
        threshold_exceeded BOOLEAN DEFAULT 0,
        triggered_at DATETIME,
        sent_at DATETIME,
        FOREIGN KEY (log_reference) REFERENCES honeypot_logs(log_id) ON DELETE CASCADE
    );
    """)

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_ip ON honeypot_logs(attacker_ip);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_time ON honeypot_logs(timestamp);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_type ON honeypot_logs(attack_type);")

    conn.commit()

    cursor.execute("SELECT COUNT(*) FROM users WHERE user_role = 'security_admin';")
    if cursor.fetchone()[0] == 0:
        admin_hash = generate_password_hash("ChangeThisPassword123!")
        cursor.execute("""
            INSERT INTO users (username, password_hash, user_role, created_at)
            VALUES (?, ?, 'security_admin', ?)
        """, ("admin", admin_hash, datetime.utcnow()))
        conn.commit()
        print("[+] تم إنشاء حساب Security Admin افتراضي: admin / ChangeThisPassword123!")
        print("[!] غيّر الباسورد دي فوراً بعد أول تسجيل دخول.")

    print("[+] تم بناء الـ Schema الجديد بالكامل بنجاح ✅")
    conn.close()

if __name__ == "__main__":
    init_database()
