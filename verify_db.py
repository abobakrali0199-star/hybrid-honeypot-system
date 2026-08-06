import sqlite3
conn = sqlite3.connect("/app/db/attacks.db")
cur = conn.cursor()
cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
tables = [r[0] for r in cur.fetchall()]
print("✅ Tables:", tables)
print("✅ Count:", len(tables))
cur.execute("SELECT username, user_role FROM users;")
users = cur.fetchall()
print("✅ Users:", users)
conn.close()
