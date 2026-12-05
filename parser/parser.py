#!/usr/bin/env python3
"""Follow Suricata eve.json and store alert events in SQLite."""
import argparse
import json
import os
import sqlite3
import time

INSERT = (
    "INSERT OR IGNORE INTO alerts (timestamp, src_ip, src_port, dest_ip, dest_port,"
    " proto, signature, category, severity) VALUES (?,?,?,?,?,?,?,?,?)"
)


UNIQUE_INDEX = (
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_unique ON alerts("
    "timestamp, src_ip, COALESCE(src_port,-1), dest_ip,"
    " COALESCE(dest_port,-1), signature)"
)


def load_state(path):
    try:
        with open(path) as f:
            s = json.load(f)
        return s.get("inode"), s.get("offset", 0)
    except (OSError, ValueError):
        return None, 0


def save_state(path, inode, offset):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"inode": inode, "offset": offset}, f)
    os.replace(tmp, path)


def parse_line(line):
    """Return a row tuple for an alert event, otherwise None."""
    try:
        ev = json.loads(line)
    except ValueError:
        return None  # invalid line
    if not isinstance(ev, dict) or ev.get("event_type") != "alert":
        return None
    a = ev.get("alert") or {}
    row = (
        ev.get("timestamp"), ev.get("src_ip"), ev.get("src_port"),
        ev.get("dest_ip"), ev.get("dest_port"), ev.get("proto"),
        a.get("signature"), a.get("category"), a.get("severity"),
    )
    # timestamp, src_ip, dest_ip and signature are NOT NULL in the schema
    if not (row[0] and row[1] and row[3] and row[6]):
        return None
    return row


def process(args, conn):
    try:
        st = os.stat(args.log)
    except OSError:
        return 0
    inode, offset = load_state(args.state)
    if inode != st.st_ino or st.st_size < offset:
        offset = 0  # new file or rotated/truncated log: start again
    count = 0
    with open(args.log, "rb") as f:
        f.seek(offset)
        while True:
            line = f.readline()
            if not line or not line.endswith(b"\n"):
                break  # end of file or half-written line: retry later
            offset += len(line)
            row = parse_line(line.decode("utf-8", errors="replace"))
            if row:
                count += conn.execute(INSERT, row).rowcount
    conn.commit()
    save_state(args.state, st.st_ino, offset)
    return count


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--log", default="/var/log/suricata/eve.json")
    p.add_argument("--db", default=os.path.expanduser("~/pfa/alerts.db"))
    p.add_argument("--state", default=os.path.expanduser("~/pfa/parser.state"))
    p.add_argument("--once", action="store_true", help="process once and exit")
    args = p.parse_args()

    conn = sqlite3.connect(args.db)
    try:
        conn.execute(UNIQUE_INDEX)
        conn.commit()
    except sqlite3.IntegrityError:
        print("duplicates exist: clean them before the unique index", flush=True)
    if args.once:
        print(f"inserted {process(args, conn)} alerts")
        return
    while True:
        n = process(args, conn)
        if n:
            print(f"inserted {n} alerts", flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
