import sqlite3, psutil, os, subprocess
from flask import Flask, render_template, jsonify, request

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "wids_forensics.db")
MAIN_SCRIPT = os.path.join(BASE_DIR, "main.py")

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/')
def dashboard():
    return render_template('dashboard.html')

@app.route('/api/metrics')
def api_metrics():
    conn = get_db_connection()
    c = conn.cursor()
    total = c.execute("SELECT COUNT(*) FROM ALERTS").fetchone()[0]
    surge = c.execute("SELECT COUNT(*) FROM ALERTS WHERE Timestamp >= datetime('now', '-1 minute')").fetchone()[0]
    
    # NEW: Fetch total breakdown for the pie chart so it never misses PMKID!
    breakdown = c.execute("SELECT Attack_Type, COUNT(*) as count FROM ALERTS GROUP BY Attack_Type").fetchall()
    chart_data = {row['Attack_Type']: row['count'] for row in breakdown}

    status = "CRITICAL: ACTIVE ATTACK" if surge > 0 else "SECURE: MONITORING"
    color = "danger" if surge > 0 else "success"
    conn.close()
    
    return jsonify({
        'total_alerts': total, 
        'network_status': status, 
        'status_color': color, 
        'chart_data': chart_data,
        'cpu': psutil.cpu_percent(), 
        'ram': psutil.virtual_memory().percent
    })

@app.route('/api/logs')
def api_logs():
    # NEW: Server-Side Pagination
    page = int(request.args.get('page', 1))
    limit = 12 # Show 12 logs per page
    offset = (page - 1) * limit
    
    conn = get_db_connection()
    c = conn.cursor()
    alerts = c.execute('SELECT Timestamp, Attack_Type, Source_MAC, Severity_Level FROM ALERTS ORDER BY Alert_ID DESC LIMIT ? OFFSET ?', (limit, offset)).fetchall()
    
    total_records = c.execute('SELECT COUNT(*) FROM ALERTS').fetchone()[0]
    total_pages = (total_records + limit - 1) // limit
    if total_pages == 0: total_pages = 1
    
    conn.close()
    
    return jsonify({
        "logs": [dict(ix) for ix in alerts],
        "current_page": page,
        "total_pages": total_pages
    })

@app.route('/api/upload_pcap', methods=['POST'])
def upload_pcap():
    if 'file' not in request.files: return jsonify({"error": "No file"}), 400
    file = request.files['file']
    filepath = os.path.join(BASE_DIR, "uploaded_analysis.pcap")
    file.save(filepath)
    
    conn = get_db_connection()
    count_before = conn.cursor().execute("SELECT COUNT(*) FROM ALERTS").fetchone()[0]
    conn.close()

    subprocess.run(["python3", MAIN_SCRIPT, "--offline", filepath])

    conn = get_db_connection()
    c = conn.cursor()
    count_after = c.execute("SELECT COUNT(*) FROM ALERTS").fetchone()[0]
    new_records_count = count_after - count_before
    
    new_alerts = []
    if new_records_count > 0:
        new_alerts = c.execute("SELECT Timestamp, Attack_Type, Source_MAC, Destination_MAC FROM ALERTS ORDER BY Alert_ID DESC LIMIT ?", (new_records_count,)).fetchall()
    conn.close()

    return jsonify([dict(ix) for ix in new_alerts])

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)