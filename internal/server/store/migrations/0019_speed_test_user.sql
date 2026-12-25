-- Who asked for the speed test: gets a mail when the result comes late.
ALTER TABLE speed_tests ADD COLUMN requested_by INTEGER REFERENCES users(id) ON DELETE SET NULL;
