"""SQL event bus with claims, fenced leases and independent consumer receipts.

PostgreSQL claims use row locks; the SQLite compatibility adapter uses its writer
transaction. Collector publication participates in the evidence transaction.
"""
from .storage import postgres, begin_write
from dataclasses import dataclass
import json
import math
import sqlite3
import time
import uuid

from .tools.online_store import connect


def _lease_window(lease_seconds, now=None):
    try:
        if type(lease_seconds) not in (int, float) or not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise ValueError("positive finite lease_seconds required")
        anchor = time.time() if now is None else float(now)
        deadline = anchor + lease_seconds
        if not math.isfinite(anchor) or not math.isfinite(deadline) or deadline <= anchor:
            raise ValueError("finite advancing lease deadline required")
        return anchor, deadline
    except OverflowError as exc:
        raise ValueError("lease value out of range") from exc


def _retry_at(retry_delay):
    """A future lease_until without a lease_token marks an event waiting for its next attempt."""
    return None if retry_delay==0 else _lease_window(retry_delay)[1]


@dataclass(frozen=True)
class Event:
    event_id: str
    topic: str
    key: str
    payload: dict
    created_at: float


@dataclass(frozen=True)
class ClaimedEvent(Event):
    lease_token: str
    attempts: int


class LocalEventBus:
    def _ensure(self, db):
        if postgres(db):
            return
        db.execute("""CREATE TABLE IF NOT EXISTS integration_events (
            event_id TEXT PRIMARY KEY,
            topic TEXT NOT NULL,
            event_key TEXT NOT NULL,
            payload TEXT NOT NULL,
            created_at REAL NOT NULL,
            published INTEGER NOT NULL DEFAULT 0,
            attempts INTEGER NOT NULL DEFAULT 0,
            lease_token TEXT,
            lease_until REAL,
            last_error TEXT
        )""")
        # Online migration for the pre-lease schema; each ALTER is additive.
        columns={row[1] for row in db.execute("PRAGMA table_info(integration_events)")}
        additions={
            "attempts":"INTEGER NOT NULL DEFAULT 0",
            "lease_token":"TEXT",
            "lease_until":"REAL",
            "last_error":"TEXT",
        }
        for name,ddl in additions.items():
            if name not in columns:
                try:
                    db.execute("ALTER TABLE integration_events ADD COLUMN %s %s" % (name,ddl))
                except sqlite3.OperationalError:
                    # Another process may have completed the same additive migration
                    # after our PRAGMA snapshot. Re-read; only that race is benign.
                    refreshed={row[1] for row in db.execute("PRAGMA table_info(integration_events)")}
                    if name not in refreshed:
                        raise
        db.execute("""CREATE INDEX IF NOT EXISTS integration_events_pending
                      ON integration_events(published,created_at,event_id)""")
        db.execute("""CREATE INDEX IF NOT EXISTS integration_events_claim
                      ON integration_events(topic,published,lease_until,created_at,event_id)""")

    @staticmethod
    def _validate_limit(limit):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("limit must be 1..1000")

    def publish(self, topic, key, payload, *, connection=None):
        if not isinstance(topic,str) or not topic or not isinstance(key,str) or not key or not isinstance(payload,dict):
            raise ValueError("topic, key and dict payload required")
        owned=connection is None
        db=connection or connect()
        try:
            self._ensure(db)
            event=Event(uuid.uuid4().hex,topic,key,dict(payload),time.time())
            db.execute("""INSERT INTO integration_events
                (event_id,topic,event_key,payload,created_at,published,attempts)
                VALUES (?,?,?,?,?,0,0)""",
                (event.event_id,event.topic,event.key,
                 json.dumps(event.payload,ensure_ascii=False,allow_nan=False),
                 event.created_at))
            if owned: db.commit()
            return event
        except BaseException:
            if owned: db.rollback()
            raise
        finally:
            if owned: db.close()

    def claim(self, topic, *, limit=100, lease_seconds=30.0, max_attempts=5, now=None):
        self._validate_limit(limit)
        if not isinstance(topic,str) or not topic:
            raise ValueError("topic must be a non-empty string")
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("positive max_attempts required")
        anchor,deadline=_lease_window(lease_seconds,now)
        db=connect()
        try:
            self._ensure(db)
            db.commit()  # schema migration must finish before the claim transaction
            begin_write(db, serialized=False)
            # Exhausted, currently-unleased poison messages become dead letters.
            db.execute("""UPDATE integration_events
                SET published=-1,last_error=COALESCE(last_error,'max_attempts_exhausted')
                WHERE topic=? AND published=0 AND attempts>=?
                  AND (lease_until IS NULL OR lease_until<=?)""",
                (topic,max_attempts,anchor))
            rows=db.execute("""SELECT event_id,topic,event_key,payload,created_at,attempts
                FROM integration_events
                WHERE topic=? AND published=0 AND attempts<?
                  AND (lease_until IS NULL OR lease_until<=?)
                ORDER BY created_at,event_id LIMIT ?""" + (" FOR UPDATE SKIP LOCKED" if postgres(db) else ""),
                (topic,max_attempts,anchor,limit)).fetchall()
            claimed=[]
            for row in rows:
                token=uuid.uuid4().hex
                attempts=int(row[5])+1
                changed=db.execute("""UPDATE integration_events
                    SET attempts=?,lease_token=?,lease_until=?,last_error=NULL
                    WHERE event_id=? AND published=0
                      AND (lease_until IS NULL OR lease_until<=?)""",
                    (attempts,token,deadline,row[0],anchor)).rowcount
                if changed:
                    claimed.append(ClaimedEvent(
                        row[0],row[1],row[2],json.loads(row[3]),row[4],token,attempts))
            db.commit()
            return claimed
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def renew(self, event_id, lease_token, *, lease_seconds=30, now=None):
        """Extend only a live, owned lease; never resurrect an expired token."""
        if not lease_token:
            raise ValueError("lease_token required")
        anchor, deadline = _lease_window(lease_seconds, now)
        grouped = isinstance(self, ConsumerGroupBus)
        table = 'integration_receipts' if grouped else 'integration_events'
        group_filter = ' AND consumer_group=?' if grouped else ''
        params = [deadline, event_id, lease_token, anchor]
        if grouped:
            params.append(self.group)
        db = connect()
        try:
            self._ensure(db)
            changed = db.execute('UPDATE ' + table + ' SET lease_until=' + ('GREATEST' if postgres(db) else 'MAX') + '(lease_until,?) '
                'WHERE event_id=? AND lease_token=? AND lease_until>? AND published=0' + group_filter,
                params).rowcount
            db.commit()
            return changed == 1
        finally:
            db.close()

    def acknowledge(self, event_id, lease_token):
        if not lease_token:
            raise ValueError("lease_token required")
        db=connect()
        try:
            self._ensure(db)
            changed=db.execute("""UPDATE integration_events
                SET published=1,lease_token=NULL,lease_until=NULL,last_error=NULL
                WHERE event_id=? AND published=0 AND lease_token=? AND lease_until>?""",
                (event_id,lease_token,time.time())).rowcount
            db.commit()
            return changed==1
        finally:
            db.close()

    def fail(self, event_id, lease_token, error, *, max_attempts=5, retry_delay=0):
        """Release the claim; retry_delay keeps the event unclaimable for that many seconds."""
        if not lease_token:
            raise ValueError("lease_token required")
        retry_at=_retry_at(retry_delay)
        db=connect()
        try:
            self._ensure(db)
            row=db.execute("""SELECT attempts FROM integration_events
                WHERE event_id=? AND published=0 AND lease_token=? AND lease_until>?""",
                (event_id,lease_token,time.time())).fetchone()
            if row is None:
                return False
            exhausted=int(row[0])>=max_attempts
            changed=db.execute("""UPDATE integration_events
                SET published=?,lease_token=NULL,lease_until=?,last_error=?
                WHERE event_id=? AND published=0 AND lease_token=? AND lease_until>?""",
                (-1 if exhausted else 0,None if exhausted else retry_at,str(error)[:1000],event_id,lease_token,time.time())).rowcount
            db.commit()
            return changed==1
        finally:
            db.close()

    def pending(self, *, limit=100, topic=None):
        """Diagnostic view; consumers must use claim(), never pending()."""
        self._validate_limit(limit)
        db=connect()
        try:
            self._ensure(db)
            if topic is None:
                rows=db.execute("""SELECT event_id,topic,event_key,payload,created_at
                    FROM integration_events WHERE published=0
                    ORDER BY created_at,event_id LIMIT ?""",(limit,)).fetchall()
            else:
                rows=db.execute("""SELECT event_id,topic,event_key,payload,created_at
                    FROM integration_events WHERE published=0 AND topic=?
                    ORDER BY created_at,event_id LIMIT ?""",(topic,limit)).fetchall()
            return [Event(row[0],row[1],row[2],json.loads(row[3]),row[4]) for row in rows]
        finally:
            db.close()

    def stats(self, *, topic=None, now=None):
        anchor=time.time() if now is None else float(now)
        db=connect()
        try:
            self._ensure(db)
            where=""
            params=[]
            if topic is not None:
                if not isinstance(topic,str) or not topic:
                    raise ValueError("topic must be a non-empty string")
                where=" AND topic=?";params.append(topic)
            pending,leased,retrying,oldest,max_attempts=db.execute("""
                SELECT COUNT(*),
                       COALESCE(SUM(CASE WHEN lease_until>? AND lease_token IS NOT NULL THEN 1 ELSE 0 END),0),
                       COALESCE(SUM(CASE WHEN lease_until>? AND lease_token IS NULL THEN 1 ELSE 0 END),0),
                       MIN(created_at),COALESCE(MAX(attempts),0)
                FROM integration_events WHERE published=0"""+where,
                [anchor,anchor,*params]).fetchone()
            dead=db.execute("SELECT COUNT(*) FROM integration_events WHERE published=-1"+where,
                            params).fetchone()[0]
            ready=pending-leased-retrying
            return {
                "topic":topic,
                "pending":pending,
                "ready":ready,
                "leased":leased,
                "retrying":retrying,
                "dead_letters":dead,
                "oldest_pending_age_seconds":
                    (max(0.0,anchor-oldest) if oldest is not None else 0.0),
                "max_attempts":max_attempts,
            }
        finally:
            db.close()

    def dead_letters(self, *, limit=100, topic=None):
        self._validate_limit(limit)
        db=connect()
        try:
            self._ensure(db)
            sql="""SELECT event_id,topic,event_key,payload,created_at,last_error,attempts
                   FROM integration_events WHERE published=-1"""
            params=[]
            if topic is not None:
                sql+=" AND topic=?";params.append(topic)
            sql+=" ORDER BY created_at,event_id LIMIT ?";params.append(limit)
            return [{"event":Event(r[0],r[1],r[2],json.loads(r[3]),r[4]),
                     "last_error":r[5],"attempts":r[6]}
                    for r in db.execute(sql,params).fetchall()]
        finally:
            db.close()

    def requeue_dead_letters(self, topic, *, limit=100):
        """Give the oldest dead letters a fresh attempt budget. Returns the event ids."""
        self._validate_limit(limit)
        if not isinstance(topic,str) or not topic:
            raise ValueError("topic must be a non-empty string")
        grouped=isinstance(self,ConsumerGroupBus)
        table='integration_receipts' if grouped else 'integration_events'
        group_filter=' AND consumer_group=?' if grouped else ''
        group=(self.group,) if grouped else ()
        dead=[item["event"].event_id for item in self.dead_letters(limit=limit,topic=topic)]
        db=connect()
        try:
            self._ensure(db);db.commit();begin_write(db, serialized=False)
            requeued=[]
            for event_id in dead:
                if db.execute('UPDATE '+table+' SET published=0,attempts=0,lease_token=NULL,lease_until=NULL '
                              'WHERE event_id=? AND published=-1'+group_filter,(event_id,*group)).rowcount:
                    requeued.append(event_id)
            db.commit()
            return requeued
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()


class ConsumerGroupBus(LocalEventBus):
    """Independent group receipts over immutable source events.

    The unqualified bus retains its legacy single-consumer cursor for graph
    deployments. Explicit groups replay the retained source from the beginning.
    Group names are operator configuration, never an input tool argument.
    """
    def __init__(self, group):
        import re
        if not isinstance(group,str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',group):
            raise ValueError('invalid consumer group')
        self.group=group

    def _ensure(self,db):
        if postgres(db):
            return
        super()._ensure(db)
        db.execute('''CREATE TABLE IF NOT EXISTS integration_receipts(
          consumer_group TEXT,event_id TEXT,published INTEGER DEFAULT 0,
          attempts INTEGER DEFAULT 0,lease_token TEXT,lease_until REAL,last_error TEXT,
          PRIMARY KEY(consumer_group,event_id))''')

    def _receipts(self,db,topic):
        self._ensure(db)
        db.execute('INSERT INTO integration_receipts(consumer_group,event_id) SELECT ?,event_id FROM integration_events WHERE topic=? ON CONFLICT DO NOTHING',(self.group,topic))

    def claim(self,topic,*,limit=100,lease_seconds=30,max_attempts=5,now=None):
        self._validate_limit(limit)
        if not isinstance(topic,str) or not topic:raise ValueError('topic required')
        if type(max_attempts) is not int or max_attempts<1:raise ValueError('invalid max attempts')
        anchor,deadline=_lease_window(lease_seconds,now)
        db=connect()
        try:
            self._ensure(db);db.commit();begin_write(db, serialized=False)
            self._receipts(db,topic)
            db.execute("UPDATE integration_receipts SET published=-1,last_error=COALESCE(last_error,'max_attempts_exhausted') "
                'WHERE consumer_group=? AND published=0 AND attempts>=? AND (lease_until IS NULL OR lease_until<=?) '
                'AND event_id IN (SELECT event_id FROM integration_events WHERE topic=?)',
                (self.group,max_attempts,anchor,topic))
            rows=db.execute('SELECT e.event_id,e.topic,e.event_key,e.payload,e.created_at,r.attempts '
                'FROM integration_events e JOIN integration_receipts r ON r.event_id=e.event_id '
                'WHERE r.consumer_group=? AND e.topic=? AND r.published=0 AND r.attempts<? '
                'AND (r.lease_until IS NULL OR r.lease_until<=?) ORDER BY e.created_at,e.event_id LIMIT ?' + (' FOR UPDATE OF r SKIP LOCKED' if postgres(db) else ''),
                (self.group,topic,max_attempts,anchor,limit)).fetchall()
            result=[]
            for row in rows:
                token=uuid.uuid4().hex
                db.execute('UPDATE integration_receipts SET attempts=attempts+1,lease_token=?,lease_until=?,last_error=NULL '
                           'WHERE consumer_group=? AND event_id=?',(token,deadline,self.group,row[0]))
                result.append(ClaimedEvent(row[0],row[1],row[2],json.loads(row[3]),row[4],token,row[5]+1))
            db.commit();return result
        except BaseException:
            db.rollback();raise
        finally:db.close()

    def acknowledge(self,event_id,lease_token):
        return self._complete(event_id,lease_token,None,5)

    def fail(self,event_id,lease_token,error,*,max_attempts=5,retry_delay=0):
        return self._complete(event_id,lease_token,str(error)[:1000],max_attempts,_retry_at(retry_delay))

    def _complete(self,event_id,token,error,max_attempts,retry_at=None):
        if not token:raise ValueError('lease token required')
        db=connect()
        try:
            self._ensure(db)
            changed=db.execute('UPDATE integration_receipts SET published=CASE WHEN CAST(? AS TEXT) IS NULL THEN 1 '
                'WHEN attempts>=? THEN -1 ELSE 0 END,lease_token=NULL,'
                'lease_until=CASE WHEN attempts>=? THEN NULL ELSE CAST(? AS DOUBLE PRECISION) END,last_error=? '
                'WHERE consumer_group=? AND event_id=? AND lease_token=? AND lease_until>? AND published=0',
                (error,max_attempts,max_attempts,retry_at,error,self.group,event_id,token,time.time())).rowcount
            db.commit();return changed==1
        finally:db.close()

    def _view(self,topic=None):
        db=connect()
        try:
            self._ensure(db)
            query=('SELECT e.event_id,e.topic,e.event_key,e.payload,e.created_at,COALESCE(r.published,0),'
                   'COALESCE(r.attempts,0),r.lease_until,r.last_error,r.lease_token FROM integration_events e '
                   'LEFT JOIN integration_receipts r ON r.event_id=e.event_id AND r.consumer_group=?')
            args=[self.group]
            if topic is not None:query+=' WHERE e.topic=?';args.append(topic)
            return db.execute(query+' ORDER BY e.created_at,e.event_id',args).fetchall()
        finally:db.close()

    def pending(self,*,limit=100,topic=None):
        self._validate_limit(limit)
        return [Event(r[0],r[1],r[2],json.loads(r[3]),r[4]) for r in self._view(topic) if r[5]==0][:limit]

    def dead_letters(self,*,limit=100,topic=None):
        self._validate_limit(limit)
        return [{'event':Event(r[0],r[1],r[2],json.loads(r[3]),r[4]),'attempts':r[6],'last_error':r[8]}
                for r in self._view(topic) if r[5]==-1][:limit]

    def stats(self,*,topic=None,now=None):
        anchor=time.time() if now is None else now
        rows=self._view(topic);pending=[r for r in rows if r[5]==0]
        held=[r[9] is not None for r in pending if (r[7] or 0)>anchor]
        leased=sum(held);retrying=len(held)-leased
        return {'consumer_group':self.group,'topic':topic,'pending':len(pending),'leased':leased,
                'retrying':retrying,'ready':len(pending)-len(held),'dead_letters':sum(r[5]==-1 for r in rows),
                'oldest_pending_age_seconds':max(0,anchor-min((r[4] for r in pending),default=anchor)),
                'max_attempts':max((r[6] for r in pending),default=0)}


def event_bus(consumer_group=None):
    return LocalEventBus() if consumer_group is None else ConsumerGroupBus(consumer_group)
