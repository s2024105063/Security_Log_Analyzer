
import sqlite3
import json
from pathlib import Path

DB_PATH = Path(__file__).parent / "security_logs.db"


def initialize_database():
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT,
            timestamp TEXT,
            rule_id TEXT,
            rule_name TEXT,
            severity TEXT,
            affected_entity TEXT,
            evidence TEXT,
            reason TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analysis_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_time TEXT,
            valid_events INTEGER,
            malformed_records INTEGER,
            total_alerts INTEGER
        )
    """)

    connection.commit()
    connection.close()


def save_alerts(alerts):
    initialize_database()

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    for alert in alerts:
        cursor.execute("""
            INSERT INTO alerts (
                alert_id, timestamp, rule_id, rule_name,
                severity, affected_entity, evidence, reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert["alert_id"],
            alert["timestamp"],
            alert["rule_id"],
            alert["rule_name"],
            alert["severity"],
            alert["affected_entity"],
            alert["evidence"],
            alert["reason"]
        ))

    connection.commit()
    connection.close()


def save_analysis_summary(valid_events, malformed_records, total_alerts):
    initialize_database()

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO analysis_runs (
            run_time, valid_events, malformed_records, total_alerts
        ) VALUES (datetime('now'), ?, ?, ?)
    """, (valid_events, malformed_records, total_alerts))

    connection.commit()
    connection.close()


def get_alerts():
    initialize_database()

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
    results = cursor.fetchall()

    connection.close()
    return results
