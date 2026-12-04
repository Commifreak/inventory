-- Power cycle count per day: an HDD's power-off retract count (ATA 192)
-- only counts as unexpected power losses when the disk was powered on again.
ALTER TABLE smart_history ADD COLUMN power_cycles INTEGER;
