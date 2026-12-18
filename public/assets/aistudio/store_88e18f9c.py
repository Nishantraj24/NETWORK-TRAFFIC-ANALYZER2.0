"""SQLite storage with parameterized queries, transactional inserts and bounded retention."""
import csv
import io
import sqlite3
import time
from contextlib import contextmanager
from ipaddress import ip_address
from threading import RLock
from .models import Packet, PROTOCOLS, SOURCES
from .detection import RULES, evaluate

SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
 id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, observed REAL NOT NULL,
 source TEXT NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, protocol TEXT NOT NULL,
 src_port INTEGER, dst_port INTEGER, size INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS packet_window ON packets(source,src_ip,observed);
CREATE TABLE IF NOT EXISTS alerts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, packet_id INTEGER NOT NULL REFERENCES packets(id) ON DELETE CASCADE,
 observed REAL NOT NULL, source TEXT NOT NULL, rule TEXT NOT NULL, alert_key TEXT NOT NULL,
 severity TEXT NOT NULL, title TEXT NOT NULL, evidence TEXT NOT NULL, guidance TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_window ON alerts(source,rule,alert_key,observed);
"""


class Store:
    def __init__(self, config, clock=time.time):
        self.cfg, self.clock, self.lock = config, clock, RLock()
        config.database.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.cfg.database, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def ingest(self, records, source):
        if not isinstance(records, list) or not 1 <= len(records) <= 250:
            raise ValueError("Batch must contain 1 to 250 metadata records")
        packets = [Packet.parse(rec, source) for rec in records]
        generated = 0
        with self.lock, self.connect() as db:
            for p in packets:
                now = self.clock()
                packet_id = db.execute(
                    "INSERT INTO packets(timestamp,observed,source,src_ip,dst_ip,protocol,src_port,dst_port,size) VALUES(?,?,?,?,?,?,?,?,?)",
                    (p.timestamp, now, p.source, p.src_ip, p.dst_ip, p.protocol,
                     p.src_port, p.dst_port, p.size)).lastrowid
                after = now - self.cfg.window
                rate = db.execute(
                    "SELECT COUNT(*) FROM packets WHERE source=? AND src_ip=? AND observed>=? AND observed<=?",
                    (source, p.src_ip, after, now)).fetchone()[0]
                ports = db.execute(
                    "SELECT COUNT(DISTINCT dst_port) FROM packets WHERE source=? AND src_ip=? AND dst_ip=? AND observed>=? AND observed<=?",
                    (source, p.src_ip, p.dst_ip, after, now)).fetchone()[0]
                for rule, evidence, key in evaluate(self.cfg, p, rate, ports):
                    if db.execute(
                        "SELECT 1 FROM alerts WHERE source=? AND rule=? AND alert_key=? AND observed>=? AND observed<=? LIMIT 1",
                        (source, rule, key, now-self.cfg.cooldown, now)).fetchone():
                        continue
                    severity, title, guidance = RULES[rule]
                    db.execute(
                        "INSERT INTO alerts(packet_id,observed,source,rule,alert_key,severity,title,evidence,guidance) VALUES(?,?,?,?,?,?,?,?,?)",
                        (packet_id, now, source, rule, key, severity, title, evidence, guidance))
                    generated += 1
            db.execute("DELETE FROM packets WHERE id <= COALESCE((SELECT id FROM packets ORDER BY id DESC LIMIT 1 OFFSET ?),-1)",
                       (self.cfg.event_limit,))
        return {"accepted": len(packets), "alerts_created": generated}

    def reset_demo(self):
        with self.lock, self.connect() as db:
            count = db.execute("DELETE FROM packets WHERE source='demo'").rowcount
        return {"removed": count}

    @staticmethod
    def filters(query):
        allowed = {"source", "protocol", "ip", "port", "limit"}
        if set(query)-allowed:
            raise ValueError("Unknown filter")
        conditions, args = [], []
        for key, choices in (("source", SOURCES), ("protocol", PROTOCOLS)):
            value = query.get(key, "")
            if value:
                if value not in choices:
                    raise ValueError(f"Invalid {key}")
                conditions.append(f"p.{key}=?")
                args.append(value)
        if query.get("ip"):
            ip = str(ip_address(query["ip"]))
            conditions.append("(p.src_ip=? OR p.dst_ip=?)")
            args.extend((ip, ip))
        if query.get("port"):
            port = int(query["port"])
            if not 0 <= port <= 65535:
                raise ValueError("Invalid port")
            conditions.append("(p.src_port=? OR p.dst_port=?)")
            args.extend((port, port))
        return (" WHERE " + " AND ".join(conditions) if conditions else ""), args

    def state(self, query):
        where, args = self.filters(query)
        limit = int(query.get("limit", "100"))
        if not 1 <= limit <= 500:
            raise ValueError("Limit must be 1 to 500")
        with self.lock, self.connect() as db:
            totals = dict(db.execute(
                "SELECT COUNT(*) AS packets,COALESCE(SUM(size),0) AS bytes,COUNT(DISTINCT src_ip) AS active_ips FROM packets p"+where,
                args).fetchone())
            totals["alerts"] = db.execute(
                "SELECT COUNT(*) FROM alerts a JOIN packets p ON p.id=a.packet_id"+where, args).fetchone()[0]
            totals["high"] = db.execute(
                "SELECT COUNT(*) FROM alerts a JOIN packets p ON p.id=a.packet_id"+where+(" AND " if where else " WHERE ")+"a.severity='High'", args).fetchone()[0]
            def rows(sql, params=args):
                return [dict(r) for r in db.execute(sql, params)]
            events = rows("SELECT p.id,p.timestamp,p.source,p.src_ip,p.dst_ip,p.protocol,p.src_port,p.dst_port,p.size FROM packets p"+where+" ORDER BY p.id DESC LIMIT ?", [*args,limit])
            alerts = rows("SELECT a.id,a.packet_id,a.source,a.rule,a.severity,a.title,a.evidence,a.guidance,p.timestamp,p.src_ip,p.dst_ip,p.dst_port FROM alerts a JOIN packets p ON p.id=a.packet_id"+where+" ORDER BY a.id DESC LIMIT 100")
            protocols = rows("SELECT p.protocol,COUNT(*) AS count FROM packets p"+where+" GROUP BY p.protocol ORDER BY count DESC")
            top = rows("SELECT p.src_ip AS ip,COUNT(*) AS count,SUM(p.size) AS bytes FROM packets p"+where+" GROUP BY p.src_ip ORDER BY count DESC LIMIT 5")
            timeline = rows("SELECT CAST(p.observed/5 AS INTEGER)*5 AS bucket,COUNT(*) AS count FROM packets p"+where+" GROUP BY bucket ORDER BY bucket DESC LIMIT 24")
        return {"totals": totals, "packets": events, "alerts": alerts, "protocols": protocols,
                "top_ips": top, "timeline": list(reversed(timeline)), "retention": self.cfg.event_limit,
                "rules": {"rate": self.cfg.rate_threshold,"scan": self.cfg.scan_threshold,
                          "window": self.cfg.window,"watched_ports": self.cfg.watched_ports}}

    def csv(self, query):
        where, args = self.filters(query)
        with self.lock, self.connect() as db:
            data = db.execute("SELECT p.id,p.timestamp,p.source,p.src_ip,p.dst_ip,p.protocol,p.src_port,p.dst_port,p.size FROM packets p"+where+" ORDER BY p.id", args)
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow([d[0] for d in data.description])
            writer.writerows(data)
        return output.getvalue()
