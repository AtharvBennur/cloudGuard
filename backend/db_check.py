import sqlite3
conn = sqlite3.connect('c:/Users/athar/OneDrive/Documents/CloudGuard/backend/cloudguard.db')
cursor = conn.cursor()
cursor.execute('SELECT name FROM sqlite_master WHERE type="table"')
tables = cursor.fetchall()
print("Tables:", [t[0] for t in tables])

# Check scans
cursor.execute('SELECT id, status, error, stage FROM scans ORDER BY created_at DESC LIMIT 5')
for row in cursor.fetchall():
    print(f"Scan ID: {row[0]}, Status: {row[1]}, Error: {row[2]}, Stage: {row[3]}")

# Check connections
cursor.execute('SELECT id, account_id, role_arn, region, status FROM aws_connections')
for row in cursor.fetchall():
    print(f"Connection: {row[0]}, Account: {row[1]}, Role: {row[2]}, Region: {row[3]}, Status: {row[4]}")

conn.close()