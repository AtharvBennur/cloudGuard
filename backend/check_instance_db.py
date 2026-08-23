import sqlite3
conn = sqlite3.connect('C:/Users/athar/OneDrive/Documents/CloudGuard/backend/instance/cloudguard.db')
cursor = conn.cursor()
cursor.execute('SELECT name FROM sqlite_master WHERE type="table"')
tables = cursor.fetchall()
print("Tables:", [t[0] for t in tables])

# Check aws_connections
cursor.execute('PRAGMA table_info(aws_connections)')
for row in cursor.fetchall():
    print(f"Column: {row}")

cursor.execute('SELECT id, account_id, region, status, role_arn FROM aws_connection')
for row in cursor.fetchall():
    print(f"Connection: {row[0]}, Account: {row[1]}, Region: '{row[2]}', Status: {row[3]}, Role: {row[4][:50] if row[4] else None}...")

conn.close()