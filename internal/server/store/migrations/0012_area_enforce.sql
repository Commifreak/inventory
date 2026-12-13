-- Windows settings the agents of an area enforce (comma separated
-- protocol.Setting* names; empty = the agents change nothing).
ALTER TABLE areas ADD COLUMN enforce TEXT NOT NULL DEFAULT '';
