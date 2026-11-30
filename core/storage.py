import sqlite3

from config import DATABASE_PATH


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                session_id TEXT,
                source_ip TEXT,
                service TEXT,
                details TEXT
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_session_id
            ON events(session_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_source_ip
            ON events(source_ip)
        """)


def save_event(event):

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO events (
                timestamp,
                event_type,
                session_id,
                source_ip,
                service,
                details
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            event.get("timestamp"),
            event.get("event_type"),
            event.get("session_id"),
            event.get("source_ip"),
            event.get("service"),
            str(event)
        ))


def get_recent_events(limit=100):

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT * FROM events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return [dict(row) for row in cursor.fetchall()]

        