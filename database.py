import sqlite3
import pandas as pd
from config import DB_PATH, DATA_DIR

def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            protocol TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            length INTEGER,
            interface TEXT,
            source TEXT
        )
        """)
        conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            alert_type TEXT,
            severity TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            description TEXT
        )
        """)

def insert_packets(records):
    if not records:
        return
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.executemany(
            """INSERT INTO packets
            (timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, interface, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [(
                r.get("timestamp"), r.get("src_ip"), r.get("dst_ip"),
                r.get("protocol"), r.get("src_port"), r.get("dst_port"),
                r.get("length"), r.get("interface"), r.get("source")
            ) for r in records]
        )

def insert_alerts(alerts):
    if not alerts:
        return
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.executemany(
            """INSERT INTO alerts
            (timestamp, alert_type, severity, src_ip, dst_ip, description)
            VALUES (?, ?, ?, ?, ?, ?)""",
            [(
                a.get("timestamp"), a.get("alert_type"), a.get("severity"),
                a.get("src_ip"), a.get("dst_ip"), a.get("description")
            ) for a in alerts]
        )

def load_packets(limit=5000):
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        return pd.read_sql_query(
            "SELECT * FROM packets ORDER BY id DESC LIMIT ?", conn, params=(limit,)
        )

def load_alerts(limit=1000):
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        return pd.read_sql_query(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", conn, params=(limit,)
        )

def clear_database():
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM packets")
        conn.execute("DELETE FROM alerts")
