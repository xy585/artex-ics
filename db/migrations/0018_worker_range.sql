-- Dynamic worker range settings.
--
-- Before this migration the platform used a single fixed `workers` setting.
-- The engine now adapts the pool between workers_min and workers_max based on
-- host CPU/memory pressure. Keep an existing fixed value as the ceiling and add
-- the default floor of 3; fresh databases use the code defaults (3–5).
INSERT INTO settings(key, value)
SELECT 'workers_max', value FROM settings WHERE key = 'workers'
ON CONFLICT (key) DO NOTHING;

INSERT INTO settings(key, value) VALUES ('workers_min', '3')
ON CONFLICT (key) DO NOTHING;
