-- Parts of an event's message (JSON, store.EventInfo) for lists in mails and
-- Telegram. NULL: events from agents and rows written before this migration.
ALTER TABLE events ADD COLUMN info TEXT;
