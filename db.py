"""Lecture 11: persistent events, transactions and parameterized queries."""
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

SCHEMA = '''CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, source_ip TEXT NOT NULL,
 event_type TEXT NOT NULL, details TEXT NOT NULL)'''


def init_db(path):
    with closing(sqlite3.connect(path, timeout=5)) as conn, conn:
        conn.execute(SCHEMA)


def add_event(path, source_ip, event_type, details):
    timestamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    with closing(sqlite3.connect(path, timeout=5)) as conn, conn:
        cur = conn.execute('INSERT INTO events(timestamp,source_ip,event_type,details) VALUES (?,?,?,?)',
                           (timestamp, source_ip, event_type, details))
        return cur.lastrowid


def read_events(path, source_ip='', event_type=''):
    with closing(sqlite3.connect(path, timeout=5)) as conn:
        return conn.execute('''SELECT id,timestamp,source_ip,event_type,details FROM events
            WHERE (? = '' OR source_ip = ?) AND (? = '' OR event_type = ?)
            ORDER BY id DESC LIMIT 500''', (source_ip, source_ip, event_type, event_type)).fetchall()


def top_talkers(path):
    with closing(sqlite3.connect(path, timeout=5)) as conn:
        return conn.execute('SELECT source_ip,COUNT(*) FROM events GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 5').fetchall()
