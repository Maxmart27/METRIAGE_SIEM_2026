-- ClickHouse 02: procedencia del evento.
--
-- `dataset` dice de qué dataset viene la fila, y vacío es telemetría en vivo. Permite
-- entrenar con un subconjunto y validar con otro. Complementa al `--namespace` de los
-- cargadores, que evita que dos redes con las mismas IPs colapsen en un nodo del grafo.

ALTER TABLE siem.events
    ADD COLUMN IF NOT EXISTS dataset LowCardinality(String) DEFAULT '';

-- El entrenamiento filtra por dataset en cada ventana
ALTER TABLE siem.events
    ADD INDEX IF NOT EXISTS idx_dataset dataset TYPE set(0) GRANULARITY 4;
