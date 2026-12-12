
import sqlite3
from pathlib import Path

# Database location
BASE_DIR = Path(__file__).resolve().parent.parent
DB_FILE = BASE_DIR / "data" / "logsentinel.db"


# Create database and alerts table
def init_db():
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            agent TEXT,
            rule_id TEXT,
            severity INTEGER,
            description TEXT,
            source_ip TEXT,
            threat_classification TEXT
        )
    """)

    connection.commit()
    connection.close()


# Save an alert
def save_alert(alert):
    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO alerts
        (timestamp, agent, rule_id, severity, description,
         source_ip, threat_classification)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        alert["timestamp"],
        alert["agent"],
        alert["rule_id"],
        alert["severity"],
        alert["description"],
        alert["source_ip"],
        alert["threat_classification"]
    ))

    connection.commit()
    connection.close()


# Retrieve all alerts
def get_all_alerts():
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
    alerts = [dict(row) for row in cursor.fetchall()]

    connection.close()
    return alerts


# Initialize database
init_db()
