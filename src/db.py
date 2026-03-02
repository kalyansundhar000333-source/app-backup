import sqlite3
from datetime import datetime
from flask import current_app

def init_db():
    """Initialize SQLite database with enhanced SOC fields"""
    try:
        db_path = current_app.config['DATABASE']
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # Create logs table if it doesn't exist
        cursor.execute('''CREATE TABLE IF NOT EXISTS logs
                     (id INTEGER PRIMARY KEY, 
                      timestamp TEXT, 
                      event TEXT, 
                      threat TEXT, 
                      risk INTEGER, 
                      solution TEXT, 
                      fixed_time TEXT,
                      status TEXT DEFAULT 'DETECTED',
                      threat_type TEXT,
                      ip_address TEXT,
                      user_agent TEXT,
                      request_method TEXT,
                      endpoint TEXT,
                      action_applied TEXT,
                      raw_payload TEXT,
                      sanitized_payload TEXT,
                      detection_rule TEXT,
                      milliseconds_to_fix INTEGER)''')
        
        # Check if new columns exist, if not add them
        cursor.execute("PRAGMA table_info(logs)")
        columns = {col[1] for col in cursor.fetchall()}
        
        new_columns = {
            'status': 'TEXT DEFAULT "DETECTED"',
            'threat_type': 'TEXT',
            'ip_address': 'TEXT',
            'user_agent': 'TEXT',
            'request_method': 'TEXT',
            'endpoint': 'TEXT',
            'action_applied': 'TEXT',
            'raw_payload': 'TEXT',
            'sanitized_payload': 'TEXT',
            'detection_rule': 'TEXT',
            'milliseconds_to_fix': 'INTEGER'
        }
        
        for col_name, col_def in new_columns.items():
            if col_name not in columns:
                try:
                    cursor.execute(f'ALTER TABLE logs ADD COLUMN {col_name} {col_def}')
                except sqlite3.OperationalError:
                    pass
        
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Database initialization error: {e}")

def update_threat_status(threat_id, new_status):
    """Update threat status to next lifecycle stage"""
    try:
        db_path = current_app.config.get('DATABASE', 'instance/db.sqlite')
        conn = sqlite3.connect(db_path)
        ts = datetime.now().isoformat()
        
        # Add timestamp for this status
        status_timestamp_field = f"{new_status.lower()}_at"
        
        conn.execute(f"""UPDATE logs 
                        SET status = ?, {status_timestamp_field} = ?
                        WHERE id = ?""",
                     (new_status, ts, threat_id))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Status update error: {e}")

def log_event(event, threat, risk, fixed_time=False, solution='', status='RESOLVED', threat_type='Unknown',
              ip_address='', user_agent='', request_method='POST', endpoint='/', action_applied='',
              raw_payload='', sanitized_payload='', detection_rule='', milliseconds_to_fix=0):
    """Log security event to database with full SOC metadata - UNIQUE per request"""
    try:
        db_path = current_app.config.get('DATABASE', 'instance/db.sqlite')
        conn = sqlite3.connect(db_path)
        ts = datetime.now().isoformat()
        fixed = ts if fixed_time else None
        
        conn.execute("""INSERT INTO logs 
                       (timestamp, event, threat, risk, solution, fixed_time, status, threat_type,
                        ip_address, user_agent, request_method, endpoint, action_applied,
                        raw_payload, sanitized_payload, detection_rule, milliseconds_to_fix)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                     (ts, event, str(threat), risk, solution, fixed, status, threat_type,
                      ip_address, user_agent, request_method, endpoint, action_applied,
                      raw_payload, sanitized_payload, detection_rule, milliseconds_to_fix))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Database error: {e}")
