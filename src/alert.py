import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "wids_forensics.db")

def alert(attack_type, source_mac, destination_mac="Unknown", severity_level="Warning"):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("INSERT INTO ALERTS (Attack_Type, Source_MAC, Destination_MAC, Severity_Level) VALUES (?, ?, ?, ?)",
              (attack_type, source_mac, destination_mac, severity_level))
    conn.commit()
    conn.close()