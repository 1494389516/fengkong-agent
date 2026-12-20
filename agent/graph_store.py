"""Graph persistence boundary.

The default backend is a dedicated SQLite database, deliberately separate from
the online decision/event authority. A production graph database can replace this
adapter without changing graph algorithms or Decision enrichment.
"""
import sqlite3
import threading
from .tools.datasource import data_dir, file_lock

_INIT_LOCK = threading.Lock()
_INITIALIZED_DBS: set = set()


class SQLiteGraphStore:
    def connect(self):
        path = data_dir()/"graph.sqlite3"
        path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path, timeout=10)
        resolved = str(path.resolve())
        inode = path.stat().st_ino if path.exists() else None
        cache_key = (resolved, inode) if inode is not None else None
        need_init = True
        if cache_key is not None:
            with _INIT_LOCK:
                need_init = cache_key not in _INITIALIZED_DBS
        if need_init:
            with file_lock(path):
                db.execute("PRAGMA journal_mode=WAL")
                db.executescript("""
                CREATE TABLE IF NOT EXISTS observations (
                  evidence_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, app TEXT NOT NULL,
                  uid TEXT, device_id TEXT NOT NULL, entity_generation TEXT NOT NULL,
                  ip TEXT, observed_at REAL NOT NULL, recorded_at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS graph_device_time
                  ON observations(tenant,app,device_id,entity_generation,observed_at);
                CREATE INDEX IF NOT EXISTS graph_uid_time
                  ON observations(tenant,app,uid,observed_at);
                CREATE INDEX IF NOT EXISTS graph_scope_recorded
                  ON observations(tenant,app,recorded_at DESC,evidence_id DESC);
                CREATE TABLE IF NOT EXISTS dirty_devices (
                  tenant TEXT NOT NULL, app TEXT NOT NULL, device_id TEXT NOT NULL,
                  entity_generation TEXT NOT NULL,
                  PRIMARY KEY(tenant,app,device_id,entity_generation));
                """)
            new_inode = path.stat().st_ino if path.exists() else None
            if new_inode is not None:
                with _INIT_LOCK:
                    _INITIALIZED_DBS.add((resolved, new_inode))
        db.execute("PRAGMA synchronous=FULL")
        return db

    def append(self,observation):
        db=self.connect()
        try:
            db.execute("""INSERT OR IGNORE INTO observations VALUES (?,?,?,?,?,?,?,?,?)""",
              (observation["evidence_id"],observation["tenant_id"],observation["app_id"],
               observation.get("uid"),observation["device_id"],observation["entity_generation"],
               observation.get("ip"),observation["observed_at"],observation["recorded_at"]))
            db.commit()
        finally: db.close()

    def scope_rows(self,tenant,app,as_of,limit=5000):
        db=self.connect()
        try:
            rows=db.execute("""SELECT evidence_id,uid,device_id,entity_generation,ip,observed_at,recorded_at
              FROM observations WHERE tenant=? AND app=? AND recorded_at<=?
              ORDER BY recorded_at DESC,evidence_id DESC LIMIT ?""",(tenant,app,as_of,limit+1)).fetchall()
            truncated=len(rows)>limit
            return rows[:limit],truncated
        finally: db.close()

    def latest_recorded_at(self,tenant,app):
        db=self.connect()
        try:
            row=db.execute("SELECT MAX(recorded_at) FROM observations WHERE tenant=? AND app=?",
                           (tenant,app)).fetchone()
            return row[0]
        finally: db.close()

    def devices_for_uid(self,tenant,app,uid):
        if not uid:
            return []
        db=self.connect()
        try:
            return db.execute("""SELECT DISTINCT device_id,entity_generation FROM observations
                WHERE tenant=? AND app=? AND uid=?""",(tenant,app,uid)).fetchall()
        finally: db.close()

    def mark_dirty(self,tenant,app,devices):
        if not devices:
            return
        db=self.connect()
        try:
            db.executemany("""INSERT OR IGNORE INTO dirty_devices VALUES (?,?,?,?)""",
                           ((tenant,app,device,generation) for device,generation in devices))
            db.commit()
        finally: db.close()

    def dirty_devices(self,limit):
        db=self.connect()
        try:
            return db.execute("""SELECT tenant,app,device_id,entity_generation
                FROM dirty_devices ORDER BY tenant,app,device_id,entity_generation LIMIT ?""",
                (limit,)).fetchall()
        finally: db.close()

    def clear_dirty(self,tenant,app,device,generation):
        db=self.connect()
        try:
            db.execute("""DELETE FROM dirty_devices WHERE tenant=? AND app=?
                AND device_id=? AND entity_generation=?""",(tenant,app,device,generation))
            db.commit()
        finally: db.close()


def graph_store():
    return SQLiteGraphStore()
