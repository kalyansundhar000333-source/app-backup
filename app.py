from flask import Flask, request, render_template, jsonify, redirect, url_for, session
import os
import sqlite3
from config import *
from src.ai_decision import process_input
from src.db import init_db, log_event

app = Flask(__name__)
app.config['DATABASE'] = 'instance/db.sqlite'
app.config['SECRET_KEY'] = 'devkey'
os.makedirs('instance', exist_ok=True)

# Initialize database with app context
with app.app_context():
    init_db()

@app.before_request
def security_gateway():
    """Intercept and scan ALL inputs pre-login at the gateway level"""
    if request.endpoint == 'static':
        return
    
    # Capture metadata
    ip_address = request.remote_addr
    user_agent = request.headers.get('User-Agent', 'Unknown')
    request_method = request.method
    endpoint = request.path

    if request.method == 'POST':
        # Process form data
        form_data = request.form.to_dict()
        
        for key in form_data:
            input_data = form_data[key]
            
            # Determine input type
            if len(input_data) > 10000:
                input_type = 'file'
            else:
                input_type = 'text'
            
            try:
                # Process through AI decision engine with metadata
                status, msg, cleaned = process_input(input_data.encode('utf-8'), input_type,
                                                     ip_address=ip_address, user_agent=user_agent,
                                                     request_method=request_method, endpoint=endpoint)
                
                if status == 'SAFE_MODE':
                    return jsonify({'alert': msg, 'safe_mode': True}), 403
            except Exception as e:
                print(f"Gateway scanning error: {e}")

        # Process uploaded files
        for file_key in request.files:
            file = request.files[file_key]
            if file and file.filename:
                file_data = file.read()
                file.seek(0)  # Reset file pointer for later use

                # Determine input type based on MIME type or file extension
                input_type = 'file'
                
                # Check file's MIME type
                file_mime = file.mimetype or ''
                if file_mime.startswith('image/'):
                    input_type = 'image'
                else:
                    # Fallback to magic library if available
                    try:
                        import magic
                        mime = magic.from_buffer(file_data[:2048], mime=True)
                        if mime.startswith('image/'):
                            input_type = 'image'
                    except ImportError:
                        pass

                try:
                    # Process through AI decision engine with metadata
                    status, msg, cleaned = process_input(file_data, input_type,
                                                         ip_address=ip_address, user_agent=user_agent,
                                                         request_method=request_method, endpoint=endpoint)
                    
                    if status == 'SAFE_MODE':
                        return jsonify({'alert': msg, 'safe_mode': True}), 403
                except Exception as e:
                    print(f"File gateway scanning error: {e}")

@app.route('/', methods=['GET', 'POST'])
def index():
    """Login page - inputs intercepted by security gateway"""
    if request.method == 'POST':
        # Gateway has already processed the input
        session['logged_in'] = True
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/admin')
def dashboard():
    """Admin SOC-style dashboard showing all logged threats and fixes"""
    try:
        conn = sqlite3.connect(app.config['DATABASE'])
        logs = conn.execute('SELECT * FROM logs ORDER BY timestamp DESC LIMIT 100').fetchall()
        conn.close()
        return render_template('dashboard.html', logs=logs)
    except Exception as e:
        return f"Error loading dashboard: {e}", 500

@app.route('/demo', methods=['GET', 'POST'])
def demo():
    """One-click demo: inject sample threats with proper lifecycle"""
    if request.method == 'POST':
        import sqlite3
        from datetime import datetime as dt
        
        # Demo threat samples with realistic lifecycle
        demo_threats = [
            {
                'threat': "<script>alert('xss')</script>",
                'type': 'XSS',
                'risk': 20,
                'rule': 'Script Tag Pattern Match',
                'action': 'Input sanitized',
                'status': 'RESOLVED',
                'ms': 156
            },
            {
                'threat': "' OR '1'='1",
                'type': 'SQL Injection',
                'risk': 40,
                'rule': 'SQL Injection Pattern',
                'action': 'Request blocked',
                'status': 'DETECTED',
                'ms': 89
            },
            {
                'threat': ".exe",
                'type': 'Malware Upload',
                'risk': 70,
                'rule': 'Executable File Type',
                'action': 'File quarantined',
                'status': 'DETECTED',
                'ms': 203
            }
        ]
        
        # Log multiple threats to show variety
        for demo in demo_threats:
            try:
                conn = sqlite3.connect(app.config['DATABASE'])
                ts = dt.now().isoformat()
                conn.execute("""INSERT INTO logs 
                           (timestamp, event, threat, risk, solution, status, threat_type,
                            ip_address, user_agent, request_method, endpoint, action_applied,
                            raw_payload, detection_rule, milliseconds_to_fix)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                         (ts, "DEMO", demo['threat'], demo['risk'], 
                          demo['action'], demo['status'], demo['type'],
                          '192.168.1.100', 'Mozilla/5.0 Demo', 'POST', '/demo',
                          demo['action'], demo['threat'][:100], demo['rule'], demo['ms']))
                conn.commit()
                conn.close()
            except Exception as e:
                print(f"Demo logging error: {e}")
        
        return jsonify({'status': 'DEMO_TRIGGERED', 'msg': '3 sample threats logged'})
    return render_template('demo.html')

@app.route('/api/logs', methods=['GET'])
def get_logs():
    """API endpoint to fetch logs as JSON"""
    try:
        conn = sqlite3.connect(app.config['DATABASE'])
        logs = conn.execute('SELECT * FROM logs ORDER BY timestamp DESC LIMIT 100').fetchall()
        conn.close()
        
        log_list = []
        for log in logs:
            log_list.append({
                'id': log[0],
                'timestamp': log[1],
                'event': log[2],
                'threat': log[3],
                'risk': log[4],
                'solution': log[5],
                'fixed_time': log[6],
                'status': log[7],
                'threat_type': log[8],
                'ip_address': log[9],
                'user_agent': log[10],
                'request_method': log[11],
                'endpoint': log[12],
                'action_applied': log[13],
                'raw_payload': log[14],
                'sanitized_payload': log[15],
                'detection_rule': log[16],
                'milliseconds_to_fix': log[17]
            })
        return jsonify(log_list)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/system-health', methods=['GET'])
def system_health():
    """API endpoint for system health metrics"""
    try:
        conn = sqlite3.connect(app.config['DATABASE'])
        
        # Get stats
        total_logs = conn.execute('SELECT COUNT(*) FROM logs').fetchone()[0]
        high_risk = conn.execute('SELECT COUNT(*) FROM logs WHERE risk > 80').fetchone()[0]
        resolved = conn.execute('SELECT COUNT(*) FROM logs WHERE status = "RESOLVED"').fetchone()[0]
        avg_time = conn.execute('SELECT AVG(milliseconds_to_fix) FROM logs WHERE milliseconds_to_fix > 0').fetchone()[0] or 0
        
        conn.close()
        
        return jsonify({
            'status': 'ONLINE',
            'total_scanned': total_logs,
            'high_risk_threats': high_risk,
            'resolved_threats': resolved,
            'avg_response_time': f"{avg_time:.0f}ms"
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='localhost', port=5000)
