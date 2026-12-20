-- Model, connection and size of the disk per history row, for the list of
-- previously seen disks (rows written before this migration have neither).
ALTER TABLE smart_history ADD COLUMN model TEXT;
ALTER TABLE smart_history ADD COLUMN external INTEGER;
ALTER TABLE smart_history ADD COLUMN size_bytes INTEGER;
