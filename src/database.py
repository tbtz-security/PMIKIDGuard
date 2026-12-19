import sqlite3

DB_NAME = "wids_logs.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    # Create a table to store alerts
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            message TEXT,
            source_mac TEXT
        )
    ''')
    conn.commit()
    conn.close()

def log_to_db(timestamp, message, source_mac):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("INSERT INTO alerts (timestamp, message, source_mac) VALUES (?, ?, ?)", 
                   (timestamp, message, source_mac))
    conn.commit()
    conn.close()

def get_recent_alert_count(minutes=5):
    """Count how many alerts happened in the last few minutes for email logic"""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    # This is a simplified check; in production, you'd compare timestamps
    # For now, we just count total rows to simulate the threshold logic
    cursor.execute("SELECT COUNT(*) FROM alerts")
    count = cursor.fetchone()[0]
    conn.close()
    return count

# Initialize the DB immediately when this script is imported
init_db()