-- Internet speed tests requested on the device page. A row is created by the
-- request; started_at is set when the agent gets it, finished_at with the result.
CREATE TABLE speed_tests (
    id           INTEGER PRIMARY KEY,
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    requested_at INTEGER NOT NULL,
    started_at   INTEGER,
    finished_at  INTEGER,
    down_mbps    REAL NOT NULL DEFAULT 0,
    up_mbps      REAL NOT NULL DEFAULT 0,
    ping_ms      REAL NOT NULL DEFAULT 0,
    adapter      TEXT NOT NULL DEFAULT '',
    wireless     INTEGER NOT NULL DEFAULT 0,
    link_mbps    INTEGER NOT NULL DEFAULT 0,
    error        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX speed_tests_device ON speed_tests(device_id, id);
