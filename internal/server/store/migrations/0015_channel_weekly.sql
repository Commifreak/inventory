-- Whether a channel also gets the weekly summary.
ALTER TABLE channels ADD COLUMN weekly INTEGER NOT NULL DEFAULT 1;
