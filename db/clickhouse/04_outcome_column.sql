-- ClickHouse 04: qué pasó y cómo salió (ADR-12).
--
--   action   qué hizo el sujeto (logon, process_create, http_request, flow…)
--   outcome  cómo terminó: success, failure o unknown
--
-- La feature `p1_failed_logins` se calcula con `outcome`. Buscar el resultado en el
-- texto de `raw_message` dependería de cómo redacta cada emisor y fallaría en silencio.
-- El default de `outcome` es unknown, el mismo que declara `Event.outcome`.

ALTER TABLE siem.events
    ADD COLUMN IF NOT EXISTS action LowCardinality(String) DEFAULT '';

ALTER TABLE siem.events
    ADD COLUMN IF NOT EXISTS outcome LowCardinality(String) DEFAULT 'unknown';

-- `p1_failed_logins` filtra por outcome en cada ventana.
ALTER TABLE siem.events
    ADD INDEX IF NOT EXISTS idx_outcome outcome TYPE set(0) GRANULARITY 4;
