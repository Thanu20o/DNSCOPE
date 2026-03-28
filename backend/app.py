from flask import Flask, jsonify, request, render_template, session, redirect, url_for
from flask_cors import CORS
from sniffer import PacketSniffer
import time

app = Flask(__name__, static_folder='static', template_folder='templates')
app.secret_key = 'dnscope-secret-key-2024'  # Change this in production
CORS(app)

sniffer = PacketSniffer()

# Demo credentials (in production, use proper authentication)
USERS = {
    'admin': 'admin123',
    'user': 'user123'
}

@app.route('/')
def index():
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    # Check if user is logged in
    if 'user' not in session:
        return redirect(url_for('index'))
    return render_template('index.html')

@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if username in USERS and USERS[username] == password:
        session['user'] = username
        return jsonify({"success": True, "message": "Login successful"})
    else:
        return jsonify({"success": False, "message": "Invalid credentials"})

@app.route('/api/logout', methods=['POST'])
def logout():
    session.pop('user', None)
    return jsonify({"success": True, "message": "Logged out"})

@app.route('/api/stats', methods=['GET'])
def get_stats():
    return jsonify(sniffer.stats)

@app.route('/api/logs', methods=['GET'])
def get_logs():
    return jsonify(sniffer.logs)

@app.route('/api/start', methods=['POST'])
def start_sniffing():
    sniffer.start_sniffing()
    return jsonify({"status": "started"})

@app.route('/api/stop', methods=['POST'])
def stop_sniffing():
    sniffer.stop_sniffing()
    return jsonify({"status": "stopped"})

@app.route('/api/reset', methods=['POST'])
def reset_data():
    sniffer.reset_data()
    return jsonify({"status": "reset"})

@app.route('/api/simulate', methods=['POST'])
def simulate_attack():
    sniffer.simulate_attack()
    return jsonify({"status": "simulated"})

@app.route('/api/upload-pcap', methods=['POST'])
def upload_pcap():
    try:
        if 'pcap' not in request.files:
            return jsonify({"success": False, "message": "No file uploaded"})
        
        file = request.files['pcap']
        if file.filename == '':
            return jsonify({"success": False, "message": "No file selected"})
        
        # Check file extension
        allowed_extensions = {'.pcap', '.pcapng', '.cap'}
        file_ext = '.' + file.filename.rsplit('.', 1)[1].lower() if '.' in file.filename else ''
        
        if file_ext not in allowed_extensions:
            return jsonify({"success": False, "message": "Invalid file type. Please upload a PCAP file."})
        
        # Save file temporarily
        import os
        import tempfile
        temp_dir = tempfile.gettempdir()
        temp_path = os.path.join(temp_dir, file.filename)
        file.save(temp_path)
        
        # Process PCAP file
        packet_count = sniffer.process_pcap(temp_path)
        
        # Clean up
        try:
            os.remove(temp_path)
        except:
            pass
        
        return jsonify({
            "success": True, 
            "message": "PCAP processed successfully",
            "packets": packet_count
        })
    except Exception as e:
        return jsonify({"success": False, "message": str(e)})

@app.route('/api/export-to-file', methods=['POST'])
def export_to_file():
    """Save CSV report to reports folder"""
    try:
        import os
        from datetime import datetime
        
        # Get data
        data = request.get_json()
        csv_content = data.get('csvContent', '')
        
        # Create reports directory if it doesn't exist
        reports_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'reports')
        os.makedirs(reports_dir, exist_ok=True)
        
        # Generate filename
        timestamp = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
        filename = f'DNScope_Report_{timestamp}.csv'
        filepath = os.path.join(reports_dir, filename)
        
        # Save file
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(csv_content)
        
        return jsonify({
            "success": True,
            "message": "Report saved successfully",
            "filename": filename,
            "path": filepath
        })
    except Exception as e:
        return jsonify({"success": False, "message": str(e)})

# Domain list management
whitelist = set()
blacklist = set()

@app.route('/api/whitelist', methods=['GET'])
def get_whitelist():
    return jsonify({"domains": list(whitelist)})

@app.route('/api/blacklist', methods=['GET'])
def get_blacklist():
    return jsonify({"domains": list(blacklist)})

@app.route('/api/whitelist/add', methods=['POST'])
def add_to_whitelist():
    data = request.get_json()
    domain = data.get('domain', '').strip().lower()
    if domain:
        whitelist.add(domain)
        return jsonify({"success": True, "message": f"Added {domain} to whitelist"})
    return jsonify({"success": False, "message": "Invalid domain"})

@app.route('/api/blacklist/add', methods=['POST'])
def add_to_blacklist():
    data = request.get_json()
    domain = data.get('domain', '').strip().lower()
    if domain:
        blacklist.add(domain)
        return jsonify({"success": True, "message": f"Added {domain} to blacklist"})
    return jsonify({"success": False, "message": "Invalid domain"})

@app.route('/api/whitelist/remove', methods=['POST'])
def remove_from_whitelist():
    data = request.get_json()
    domain = data.get('domain', '').strip().lower()
    if domain in whitelist:
        whitelist.remove(domain)
        return jsonify({"success": True, "message": f"Removed {domain} from whitelist"})
    return jsonify({"success": False, "message": "Domain not found"})

@app.route('/api/blacklist/remove', methods=['POST'])
def remove_from_blacklist():
    data = request.get_json()
    domain = data.get('domain', '').strip().lower()
    if domain in blacklist:
        blacklist.remove(domain)
        return jsonify({"success": True, "message": f"Removed {domain} from blacklist"})
    return jsonify({"success": False, "message": "Domain not found"})

if __name__ == '__main__':
    app.run(debug=True, port=5000)
