import json, sqlite3, time
from pathlib import Path

class IntelligenceCache:
    """SQLite TTL cache. Stores public-source responses, not submitted messages."""
    def __init__(self, db_path="data/intelligence_cache.sqlite3"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS cache (
                cache_key TEXT PRIMARY KEY, source TEXT NOT NULL,
                payload TEXT NOT NULL, fetched_at REAL NOT NULL, expires_at REAL NOT NULL
            )""")

    def get(self, key):
        with sqlite3.connect(self.db_path) as db:
            row = db.execute("SELECT payload, expires_at FROM cache WHERE cache_key=?", (key,)).fetchone()
        if not row or row[1] <= time.time():
            return None
        try:
            return json.loads(row[0])
        except (ValueError, TypeError):
            return None

    def set(self, key, source, payload, ttl_seconds):
        now = time.time()
        with sqlite3.connect(self.db_path) as db:
            db.execute("""INSERT INTO cache VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET source=excluded.source,
                payload=excluded.payload, fetched_at=excluded.fetched_at,
                expires_at=excluded.expires_at""",
                (key, source, json.dumps(payload, ensure_ascii=False), now, now + ttl_seconds))

    def delete_expired(self):
        with sqlite3.connect(self.db_path) as db:
            db.execute("DELETE FROM cache WHERE expires_at <= ?", (time.time(),))
