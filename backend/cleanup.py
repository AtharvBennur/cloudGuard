import sqlite3
conn = sqlite3.connect('c:/Users/athar/OneDrive/Documents/CloudGuard/backend/instance/cloudguard.db')
c = conn.cursor()
c.execute("DELETE FROM scan WHERE id='test-scan-debug'")
conn.commit()
print('Deleted stale scan')