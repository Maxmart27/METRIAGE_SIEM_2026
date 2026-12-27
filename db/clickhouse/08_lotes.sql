-- ClickHouse 08: raíz de Merkle de cada lote del worker (ADR-26).
--
--   siem.events.batch_id   lote del evento, vacío si no pasó por la cola
--   siem.evidence_batches  una fila por lote: raíz (RFC 6962), cantidad de eventos,
--                          posiciones de la cola y momento de escritura
--
-- La raíz resume los `content_sha256` del lote en orden de cola. Alterar, quitar o
-- agregar un evento la cambia, y el sellador firma las raíces. También permite probar
-- un evento con log₂ n hashes sin mostrar los demás (`services/common/merkle.py`).
--
-- `written_at` lo pone ClickHouse: contra ese reloj corta las épocas el sellador.
-- `batch_id` es determinista, y ReplacingMergeTree absorbe el reproceso de un lote.
-- Vence al año, como los eventos. Lo preservado se copia a la bóveda (09).

ALTER TABLE siem.events ADD COLUMN IF NOT EXISTS batch_id String DEFAULT '';

CREATE TABLE IF NOT EXISTS siem.evidence_batches
(
    batch_id        String,
    worker          LowCardinality(String) DEFAULT '',
    written_at      DateTime64(3, 'UTC')   DEFAULT now64(3),
    first_stream_id String,
    last_stream_id  String,
    events          UInt32,
    -- sobre `unhex(content_sha256)` de cada evento, en orden de cola
    merkle_root     String
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(written_at)
ORDER BY batch_id
TTL toDateTime(written_at) + INTERVAL 365 DAY DELETE;
