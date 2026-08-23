import sqlite3
conn = sqlite3.connect('C:/Users/athar/OneDrive/Documents/CloudGuard/backend/instance/cloudguard.db')
cursor = conn.cursor()

# Check scan_coverage table schema
cursor.execute('PRAGMA table_info(scan_coverage)')
print("scan_coverage columns:")
for row in cursor.fetchall():
    print(f"  {row[1]}: {row[2]}")

# Check if there are any records in scan_coverage
cursor.execute('SELECT COUNT(*) FROM scan_coverage')
print(f"\nTotal scan_coverage records: {cursor.fetchone()[0]}")

# Sample a few records
cursor.execute('SELECT id, scan_id, region, service, status FROM scan_coverage LIMIT 3')
print("\nSample records:")
for row in cursor.fetchall():
    print(f"  {row}")

conn.close()