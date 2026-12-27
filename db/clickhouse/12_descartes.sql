-- ClickHouse 12: copia durable de la cuarentena de la cola (ADR-32).
--
-- La cola `ingest:descartes` de Redis tiene tope (~100.000) y recorta lo más viejo.
-- Acá queda cada mensaje aceptado con 202 que no se pudo procesar, con su sobre.
--
--   etapa     `decodificacion` (sobre ilegible o huella que no cierra) o `persistencia`
--             (una base lo rechazó de a uno INGEST_MAX_INTENTOS veces)
--   envelope  el sobre en bytes, tal cual: uno ilegible puede no ser UTF-8
--
-- El worker escribe acá ANTES de confirmar el mensaje: si ClickHouse no responde, queda
-- pendiente y se reintenta. Vence al año, como los eventos.

CREATE TABLE IF NOT EXISTS siem.ingest_descartes
(
    descartado_at  DateTime64(3, 'UTC')   DEFAULT now64(3),
    stream_id      String,
    etapa          LowCardinality(String),
    motivo         String,
    intentos       UInt16                 DEFAULT 0,
    worker         LowCardinality(String) DEFAULT '',
    agent_id       LowCardinality(String) DEFAULT '',
    content_sha256 String                 DEFAULT '',
    envelope       String                 CODEC(ZSTD(3))
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(descartado_at)
ORDER BY (stream_id, descartado_at)
TTL toDateTime(descartado_at) + INTERVAL 365 DAY DELETE
SETTINGS fsync_after_insert = 1, fsync_part_directory = 1;
