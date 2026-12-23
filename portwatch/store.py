"""Saved scans (SQLite) and the comparison between two of them."""

import os
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, NamedTuple

SCHEMA = """
create table if not exists scans (
    id      integer primary key,
    target  text    not null,
    ports   text    not null,
    started text    not null,
    hosts   integer not null
);
create table if not exists open_ports (
    scan_id integer not null references scans(id) on delete cascade,
    host    text    not null,
    port    integer not null,
    service text    not null,
    detail  text    not null,
    primary key (scan_id, host, port)
);
"""


class Entry(NamedTuple):
    host: str
    port: int
    service: str
    detail: str


@dataclass
class Scan:
    id: int
    target: str
    ports: str
    started: datetime
    hosts: int
    open_count: int = 0


@dataclass
class Changes:
    opened: List[Entry] = field(default_factory=list)
    closed: List[Entry] = field(default_factory=list)
    changed: List[tuple] = field(default_factory=list)  # (before, after)

    def __bool__(self):
        return bool(self.opened or self.closed or self.changed)


def default_db_path():
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "portwatch", "scans.db")


def compare(old, new):
    """old and new are what Store.entries() returns."""
    changes = Changes()
    for key in sorted(new, key=_sort_key):
        if key not in old:
            changes.opened.append(new[key])
        elif old[key][2:] != new[key][2:]:
            changes.changed.append((old[key], new[key]))
    for key in sorted(old, key=_sort_key):
        if key not in new:
            changes.closed.append(old[key])
    return changes


def _sort_key(key):
    host, port = key
    return tuple(int(part) for part in host.split(".")), port


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("pragma foreign_keys = on")
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def save(self, target, ports, host_count, found):
        started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self.db:
            cursor = self.db.execute(
                "insert into scans (target, ports, started, hosts) values (?, ?, ?, ?)",
                (target, ports, started, host_count),
            )
            scan_id = cursor.lastrowid
            self.db.executemany(
                "insert into open_ports values (?, ?, ?, ?, ?)",
                [
                    (scan_id, host, hit.port, hit.service or "", hit.detail)
                    for host, hits in found.items()
                    for hit in hits
                ],
            )
        return scan_id

    def latest(self, target, ports=None, before=None):
        sql = "select id, target, ports, started, hosts from scans where target = ?"
        args = [target]
        if ports is not None:
            sql += " and ports = ?"
            args.append(ports)
        if before is not None:
            sql += " and id < ?"
            args.append(before)
        row = self.db.execute(sql + " order by id desc limit 1", args).fetchone()
        return _scan(row) if row else None

    def history(self, limit=20):
        rows = self.db.execute(
            """select id, target, ports, started, hosts,
                      (select count(*) from open_ports where scan_id = scans.id)
               from scans order by id desc limit ?""",
            (limit,),
        ).fetchall()
        return [_scan(row) for row in rows]

    def entries(self, scan_id):
        rows = self.db.execute(
            "select host, port, service, detail from open_ports where scan_id = ?",
            (scan_id,),
        )
        return {(host, port): Entry(host, port, service, detail) for host, port, service, detail in rows}


def _scan(row):
    scan_id, target, ports, started, hosts, *rest = row
    return Scan(scan_id, target, ports, datetime.fromisoformat(started), hosts, *rest)
