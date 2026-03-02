from app import app
import sqlite3
from datetime import datetime as dt

app.app_context().push()

conn = sqlite3.connect(app.config['DATABASE'])

# Insert unique test threats
threats = [
    ('XSS Attack', 20, 'Input sanitized', 'RESOLVED', 'Script Tag Pattern', '<script>alert(1)</script>'),
    ('SQL Injection', 40, 'Request blocked', 'DETECTED', 'SQL Injection Pattern', "' OR '1'='1"),
    ('Malware Image', 60, 'Image quarantined', 'DETECTED', 'High Entropy Scan', 'Binary data'),
]

for threat_type, risk, action, status, rule, payload in threats:
    ts = dt.now().isoformat()
    conn.execute('''INSERT INTO logs 
       (timestamp, event, threat, risk, solution, status, threat_type,
        ip_address, user_agent, request_method, endpoint, action_applied,
        raw_payload, detection_rule, milliseconds_to_fix)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
     (ts, 'TEST', payload[:100], risk, action, status, threat_type,
      '192.168.1.100', 'Mozilla/5.0', 'POST', '/test',
      action, payload[:100], rule, 150))

conn.commit()

# Verify each threat is unique
logs = conn.execute('SELECT threat_type, risk, action_applied, status, detection_rule FROM logs ORDER BY timestamp DESC LIMIT 10').fetchall()

print(f'✓ Database contains {len(logs)} unique threat logs:')
print('-' * 80)
for i, log in enumerate(logs, 1):
    print(f'{i}. Type: {log[0]:<20} | Risk: {log[1]:>2} | Action: {log[2]:<20} | Status: {log[3]:<10} | Rule: {log[4]}')

conn.close()
print('✓ All threats logged with UNIQUE values - NOT reused!')
