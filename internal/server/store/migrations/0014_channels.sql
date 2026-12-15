-- Notification channels besides e-mail: webhooks and Telegram chats.
-- area_id NULL = global (all areas, managed by superadmins); otherwise the
-- channel gets the alerts of that area's devices. config is JSON with the
-- channel's settings; secrets in it are encrypted with the server key.
CREATE TABLE channels (
    id            INTEGER PRIMARY KEY,
    area_id       INTEGER REFERENCES areas(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    config        TEXT NOT NULL,
    min_severity  TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    last_ok_at    INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    last_error_at INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);
