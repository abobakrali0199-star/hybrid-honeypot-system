import sqlite3
import os

DB_PATH = "/app/db/attacks.db"

def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS attacks (
            attack_id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT NOT NULL,
            dst_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            honeypot_source TEXT NOT NULL,
            timestamp DATETIME NOT NULL,
            country TEXT,
            isp TEXT
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS sessions (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            attack_id INTEGER NOT NULL,
            start_time DATETIME NOT NULL,
            end_time DATETIME,
            duration_sec INTEGER,
            commands_count INTEGER DEFAULT 0,
            client_version TEXT,
            sensor TEXT,
            FOREIGN KEY (attack_id) REFERENCES attacks(attack_id)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS login_attempts (
            attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
            attack_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            success BOOLEAN DEFAULT 0,
            attempt_time DATETIME NOT NULL,
            protocol TEXT,
            FOREIGN KEY (attack_id) REFERENCES attacks(attack_id)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS commands (
            command_id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            command_text TEXT NOT NULL,
            execution_time DATETIME NOT NULL,
            output_snippet TEXT,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS file_transfers (
            transfer_id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            file_name TEXT NOT NULL,
            file_hash TEXT,
            file_size INTEGER,
            direction TEXT,
            FOREIGN KEY (session_id) REFERENCES sessions(session_id)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS alert_logs (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            attack_id INTEGER NOT NULL,
            trigger_time DATETIME NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            delivered_via TEXT,
            acknowledged BOOLEAN DEFAULT 0,
            FOREIGN KEY (attack_id) REFERENCES attacks(attack_id)
        )
    ''')
    conn.commit()
    conn.close()
    print("Database initialized successfully")

def insert_attack(src_ip, dst_port, protocol, honeypot_source, timestamp):
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        INSERT INTO attacks
        (src_ip, dst_port, protocol, honeypot_source, timestamp)
        VALUES (?, ?, ?, ?, ?)
    ''', (src_ip, dst_port, protocol, honeypot_source, timestamp))
    attack_id = c.lastrowid
    conn.commit()
    conn.close()
    return attack_id

def insert_login(attack_id, username, password, success, attempt_time, protocol):
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        INSERT INTO login_attempts
        (attack_id, username, password, success, attempt_time, protocol)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (attack_id, username, password, success, attempt_time, protocol))
    conn.commit()
    conn.close()

def insert_session(attack_id, start_time, sensor, client_version=""):
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        INSERT INTO sessions
        (attack_id, start_time, sensor, client_version)
        VALUES (?, ?, ?, ?)
    ''', (attack_id, start_time, sensor, client_version))
    session_id = c.lastrowid
    conn.commit()
    conn.close()
    return session_id

def insert_alert(attack_id, alert_type, severity, delivered_via):
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        INSERT INTO alert_logs
        (attack_id, trigger_time, alert_type, severity, delivered_via)
        VALUES (?, datetime('now'), ?, ?, ?)
    ''', (attack_id, alert_type, severity, delivered_via))
    conn.commit()
    conn.close()

def get_recent_attacks(limit=100):
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        SELECT * FROM attacks
        ORDER BY timestamp DESC
        LIMIT ?
    ''', (limit,))
    rows = [dict(row) for row in c.fetchall()]
    conn.close()
    return rows

def get_statistics():
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) as total FROM attacks")
    total = c.fetchone()["total"]
    c.execute("SELECT COUNT(*) as total FROM login_attempts")
    total_logins = c.fetchone()["total"]
    c.execute('''
        SELECT src_ip, COUNT(*) as count
        FROM attacks GROUP BY src_ip
        ORDER BY count DESC LIMIT 5
    ''')
    top_ips = [dict(row) for row in c.fetchall()]
    c.execute('''
        SELECT protocol, COUNT(*) as count
        FROM attacks GROUP BY protocol
        ORDER BY count DESC
    ''')
    protocols = [dict(row) for row in c.fetchall()]
    c.execute('''
        SELECT honeypot_source, COUNT(*) as count
        FROM attacks GROUP BY honeypot_source
    ''')
    sources = [dict(row) for row in c.fetchall()]
    conn.close()
    return {
        "total_attacks": total,
        "total_logins": total_logins,
        "top_ips": top_ips,
        "protocols": protocols,
        "sources": sources
    }

def get_heatmap_data():
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        SELECT strftime('%H', timestamp) as hour,
        COUNT(*) as count FROM attacks
        GROUP BY hour ORDER BY hour
    ''')
    rows = [dict(row) for row in c.fetchall()]
    conn.close()
    return rows

def get_alerts(limit=50):
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        SELECT * FROM alert_logs
        ORDER BY trigger_time DESC LIMIT ?
    ''', (limit,))
    rows = [dict(row) for row in c.fetchall()]
    conn.close()
    return rows
