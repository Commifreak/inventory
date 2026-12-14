-- Policies: how a setting the agents can enforce is handled – globally
-- (area_id and device_id NULL), per area or per device (overrides).
-- mode: off (not managed), monitor (target value, not changed),
-- enforce (the agent keeps the target value). No row = inherit.
CREATE TABLE policies (
    area_id    INTEGER REFERENCES areas(id) ON DELETE CASCADE,
    device_id  TEXT REFERENCES devices(id) ON DELETE CASCADE,
    setting    TEXT NOT NULL,
    mode       TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX policies_target ON policies(IFNULL(area_id, 0), IFNULL(device_id, ''), setting);

-- The settings areas enforced so far become enforce policies of the area.
WITH RECURSIVE split(area_id, rest, setting) AS (
    SELECT id, enforce || ',', '' FROM areas WHERE enforce != ''
    UNION ALL
    SELECT area_id, substr(rest, instr(rest, ',') + 1), substr(rest, 1, instr(rest, ',') - 1) FROM split WHERE rest != ''
)
INSERT INTO policies(area_id, setting, mode, updated_at)
SELECT area_id, setting, 'enforce', CAST(strftime('%s', 'now') AS INTEGER) FROM split WHERE setting != '';

ALTER TABLE areas DROP COLUMN enforce;
