import json
import sqlite3
from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 timestamp TEXT NOT NULL, source TEXT NOT NULL,
 prediction TEXT NOT NULL, severity TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'open', payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS flows_prediction ON flows(prediction, id);
CREATE INDEX IF NOT EXISTS flows_source ON flows(source, id);
CREATE TABLE IF NOT EXISTS logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
 level TEXT NOT NULL, event TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL);
"""

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    db.execute("INSERT OR IGNORE INTO settings VALUES (1, ?)", (json.dumps({
        "scenario": "normal", "simulationEnabled": False,
        "runStartId": 0,
    }),))
    db.commit()

def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def settings():
    return json.loads(get_db().execute("SELECT payload FROM settings WHERE id=1").fetchone()[0])
