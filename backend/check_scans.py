import sqlite3
conn = sqlite3.connect('C:/Users/athar/OneDrive/Documents/CloudGuard/backend/instance/cloudguard.db')
cursor = conn.cursor()

# Get recent scans with errors
cursor.execute('SELECT id, status, error, created_at FROM scan WHERE error IS NOT NULL ORDER BY created_at DESC LIMIT 5')
for row in cursor.fetchall():
    print(f"Scan: {row[0]}, Status: {row[1]}, Error: {row[2]}, Created: {row[3]}")

conn.close()