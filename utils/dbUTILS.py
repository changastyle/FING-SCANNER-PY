#!/usr/bin/env python3
"""
DB UTILS - Persistencia SQLite de redes y dispositivos.

Esquema:
- networks: redes escaneadas (cidr, gateway, primer/ultimo escaneo)
- devices:  dispositivos por (network_id, mac). Guarda nombre custom y mejor info conocida.
- scans:    cada ejecucion del escaner
- scan_results: ips/info por dispositivo en cada scan (historial)
"""

import os
import sqlite3
import json
import time
from datetime import datetime


DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'fingpc.db')


SCHEMA = """
CREATE TABLE IF NOT EXISTS networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT UNIQUE NOT NULL,
    gateway TEXT,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL,
    mac TEXT NOT NULL,
    custom_name TEXT,
    last_ip TEXT,
    last_hostname TEXT,
    vendor TEXT,
    model TEXT,
    os TEXT,
    device_type TEXT,
    is_gateway INTEGER DEFAULT 0,
    notes TEXT,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    times_seen INTEGER DEFAULT 1,
    UNIQUE(network_id, mac),
    FOREIGN KEY (network_id) REFERENCES networks(id)
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL,
    started_at REAL NOT NULL,
    finished_at REAL,
    hosts_found INTEGER DEFAULT 0,
    FOREIGN KEY (network_id) REFERENCES networks(id)
);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    device_id INTEGER NOT NULL,
    ip TEXT,
    hostname TEXT,
    open_ports TEXT,
    extra_json TEXT,
    seen_at REAL NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (device_id) REFERENCES devices(id)
);

CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac);
CREATE INDEX IF NOT EXISTS idx_devices_network ON devices(network_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_device ON scan_results(device_id);
"""


class DBUtils:
    def __init__(self, db_path=DEFAULT_DB_PATH):
        self.db_path = db_path
        self._init_schema()

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self):
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    # ---------- Networks ----------
    def upsert_network(self, cidr, gateway=None):
        now = time.time()
        with self._conn() as conn:
            cur = conn.execute("SELECT id FROM networks WHERE cidr = ?", (cidr,))
            row = cur.fetchone()
            if row:
                conn.execute("UPDATE networks SET last_seen = ?, gateway = COALESCE(?, gateway) WHERE id = ?",
                             (now, gateway, row['id']))
                return row['id']
            cur = conn.execute(
                "INSERT INTO networks (cidr, gateway, first_seen, last_seen) VALUES (?,?,?,?)",
                (cidr, gateway, now, now)
            )
            return cur.lastrowid

    def list_networks(self):
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM networks ORDER BY last_seen DESC").fetchall()
            return [dict(r) for r in rows]

    # ---------- Devices ----------
    def upsert_device(self, network_id, mac, **fields):
        """Inserta o actualiza un dispositivo. Solo actualiza campos no nulos.
        Conserva siempre custom_name y notes existentes."""
        now = time.time()
        mac = (mac or '').lower()
        with self._conn() as conn:
            cur = conn.execute(
                "SELECT * FROM devices WHERE network_id = ? AND mac = ?",
                (network_id, mac)
            )
            row = cur.fetchone()

            if row:
                # Update solo de campos no nulos / mejores
                updates = []
                values = []
                for key in ('last_ip', 'last_hostname', 'vendor', 'model',
                            'os', 'device_type', 'is_gateway'):
                    val = fields.get(key)
                    if val is not None and val != '' and val != 'Unknown':
                        updates.append(f"{key} = ?")
                        values.append(val)
                updates.append("last_seen = ?")
                values.append(now)
                updates.append("times_seen = times_seen + 1")
                values.append(row['id'])
                conn.execute(
                    f"UPDATE devices SET {', '.join(updates)} WHERE id = ?",
                    values
                )
                return row['id']

            # Insert nuevo
            cur = conn.execute(
                """INSERT INTO devices
                   (network_id, mac, last_ip, last_hostname, vendor, model, os,
                    device_type, is_gateway, first_seen, last_seen, times_seen)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,1)""",
                (network_id, mac,
                 fields.get('last_ip'), fields.get('last_hostname'),
                 fields.get('vendor'), fields.get('model'),
                 fields.get('os'), fields.get('device_type'),
                 1 if fields.get('is_gateway') else 0,
                 now, now)
            )
            return cur.lastrowid

    def set_custom_name(self, device_id, name):
        with self._conn() as conn:
            conn.execute("UPDATE devices SET custom_name = ? WHERE id = ?", (name, device_id))

    def set_notes(self, device_id, notes):
        with self._conn() as conn:
            conn.execute("UPDATE devices SET notes = ? WHERE id = ?", (notes, device_id))

    def list_devices(self, network_id=None):
        with self._conn() as conn:
            base_query = """
                SELECT d.*, n.cidr,
                       (SELECT sr.open_ports FROM scan_results sr
                        WHERE sr.device_id = d.id
                        ORDER BY sr.seen_at DESC LIMIT 1) AS last_open_ports
                FROM devices d JOIN networks n ON d.network_id = n.id
            """
            if network_id is not None:
                rows = conn.execute(
                    base_query + " WHERE d.network_id = ? ORDER BY d.is_gateway DESC, d.last_ip",
                    (network_id,)
                ).fetchall()
            else:
                rows = conn.execute(
                    base_query + " ORDER BY n.cidr, d.is_gateway DESC, d.last_ip"
                ).fetchall()
            return [dict(r) for r in rows]

    def get_device(self, device_id):
        with self._conn() as conn:
            row = conn.execute(
                """SELECT d.*, n.cidr,
                          (SELECT sr.open_ports FROM scan_results sr
                           WHERE sr.device_id = d.id
                           ORDER BY sr.seen_at DESC LIMIT 1) AS last_open_ports
                   FROM devices d JOIN networks n ON d.network_id = n.id
                   WHERE d.id = ?""",
                (device_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_device_by_mac(self, network_id, mac):
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE network_id = ? AND mac = ?",
                (network_id, (mac or '').lower())
            ).fetchone()
            return dict(row) if row else None

    # ---------- Scans ----------
    def start_scan(self, network_id):
        with self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO scans (network_id, started_at) VALUES (?, ?)",
                (network_id, time.time())
            )
            return cur.lastrowid

    def finish_scan(self, scan_id, hosts_found):
        with self._conn() as conn:
            conn.execute(
                "UPDATE scans SET finished_at = ?, hosts_found = ? WHERE id = ?",
                (time.time(), hosts_found, scan_id)
            )

    def add_scan_result(self, scan_id, device_id, ip, hostname, open_ports, extra=None):
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO scan_results
                   (scan_id, device_id, ip, hostname, open_ports, extra_json, seen_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (scan_id, device_id, ip, hostname,
                 ','.join(map(str, open_ports or [])),
                 json.dumps(extra or {}),
                 time.time())
            )

    def get_device_history(self, device_id, limit=20):
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT sr.*, s.started_at as scan_started
                   FROM scan_results sr JOIN scans s ON sr.scan_id = s.id
                   WHERE sr.device_id = ? ORDER BY sr.seen_at DESC LIMIT ?""",
                (device_id, limit)
            ).fetchall()
            return [dict(r) for r in rows]


if __name__ == "__main__":
    db = DBUtils()
    print("DB inicializada en:", db.db_path)
    print("Networks:", db.list_networks())
