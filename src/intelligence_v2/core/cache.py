import sqlite3, json, hashlib
from pathlib import Path
from datetime import datetime, timezone, timedelta

class Cache:
    def __init__(self, path="data/intelligence_v2_cache.sqlite3"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TABLE IF NOT EXISTS cache (k TEXT PRIMARY KEY, v TEXT NOT NULL, expires TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS sightings (indicator_hash TEXT, kind TEXT, first_seen TEXT, last_seen TEXT, count INTEGER DEFAULT 1, PRIMARY KEY(indicator_hash,kind))")

    def get(self, key):
        with sqlite3.connect(self.path) as c:
            row = c.execute("SELECT v, expires FROM cache WHERE k=?", (key,)).fetchone()
        if not row: return None
        if row[1] < datetime.now(timezone.utc).isoformat(): return None
        try: return json.loads(row[0])
        except Exception: return None

    def set(self, key, value, ttl_hours=24):
        exp = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
        with sqlite3.connect(self.path) as c:
            c.execute("INSERT OR REPLACE INTO cache(k,v,expires) VALUES(?,?,?)",
                      (key, json.dumps(value, ensure_ascii=False, default=str), exp))

    def sight(self, kind, value):
        h = hashlib.sha256(str(value).lower().encode()).hexdigest()
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.path) as c:
            c.execute("""INSERT INTO sightings(indicator_hash,kind,first_seen,last_seen,count)
                         VALUES(?,?,?,?,1) ON CONFLICT(indicator_hash,kind)
                         DO UPDATE SET last_seen=excluded.last_seen,count=count+1""", (h,kind,now,now))
            row = c.execute("SELECT count,first_seen,last_seen FROM sightings WHERE indicator_hash=? AND kind=?", (h,kind)).fetchone()
        return {"hash":h,"kind":kind,"sightings":row[0],"first_seen":row[1],"last_seen":row[2]}
