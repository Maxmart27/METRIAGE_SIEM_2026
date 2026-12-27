-- ClickHouse 03: pilar del evento (ADR-11).
--
-- `pillar` dice con qué clase de sensor se vio el evento: identity (P1), host (P2),
-- network (P3) o appdb (P4). El default es network, el pilar de los flujos NetFlow.

ALTER TABLE siem.events
    ADD COLUMN IF NOT EXISTS pillar LowCardinality(String) DEFAULT 'network';

-- El entrenamiento filtra por pilar en cada ventana.
ALTER TABLE siem.events
    ADD INDEX IF NOT EXISTS idx_pillar pillar TYPE set(0) GRANULARITY 4;
