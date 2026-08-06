"""
Query Speed Measurement Script
يقيس زمن تنفيذ الاستعلامات الرئيسية المستخدمة في لوحة التحكم
"""
import sqlite3
import time

DB_PATH = "/app/db/attacks.db"  # المسار جوه الحاوية

def measure(label, query, params=()):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    start = time.time()
    cur.execute(query, params)
    rows = cur.fetchall()
    end = time.time()
    conn.close()
    elapsed_ms = (end - start) * 1000
    print(f"[{label}] {elapsed_ms:.2f} ms — {len(rows)} rows returned")
    return elapsed_ms

print("=" * 60)
print("QUERY SPEED MEASUREMENT — Hybrid Honeypot Dashboard")
print("=" * 60)

measure(
    "Recent Attack Logs (Dashboard)",
    "SELECT * FROM honeypot_logs ORDER BY timestamp DESC LIMIT 15"
)

measure(
    "Honeypot Source Breakdown",
    "SELECT source_honeypot, COUNT(*) FROM honeypot_logs GROUP BY source_honeypot"
)

measure(
    "Shell Sessions (last 10)",
    "SELECT * FROM shell_sessions ORDER BY session_id DESC LIMIT 10"
)

measure(
    "Full Forensic Report Query (no filter)",
    "SELECT * FROM honeypot_logs ORDER BY timestamp DESC"
)

print("=" * 60)
print("Done. Copy these numbers into Table 3.2 of Chapter 3.")
