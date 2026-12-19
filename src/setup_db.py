import sqlite3
import os

DB_NAME = "wids_forensics.db"

def init_db():
    # Remove the old/corrupted file if it exists
    if os.path.exists(DB_NAME):
        os.remove(DB_NAME)
        
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    
    # Create the ALERTS table
    c.execute('''
        CREATE TABLE ALERTS (
            Alert_ID INTEGER PRIMARY KEY AUTOINCREMENT,
            Timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            Attack_Type TEXT,
            Source_MAC TEXT,
            Destination_MAC TEXT,
            Severity_Level TEXT
        )
    ''')
    
    conn.commit()
    conn.close()
    print(f"[*] Database '{DB_NAME}' initialized successfully with table 'ALERTS'.")

if __name__ == "__main__":
    init_db()