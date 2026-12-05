CREATE TABLE IF NOT EXISTS alerts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT    NOT NULL,
    src_ip    TEXT    NOT NULL,
    src_port  INTEGER,
    dest_ip   TEXT    NOT NULL,
    dest_port INTEGER,
    proto     TEXT,
    signature TEXT    NOT NULL,
    category  TEXT,
    severity  INTEGER
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    ip         TEXT PRIMARY KEY,
    blocked_at TEXT NOT NULL,
    reason     TEXT,
    unblock_at TEXT,
    unblocked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_src  ON alerts(src_ip);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_unique ON alerts(timestamp, src_ip, COALESCE(src_port,-1), dest_ip, COALESCE(dest_port,-1), signature);
