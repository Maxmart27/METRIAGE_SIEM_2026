-- ClickHouse 01: esquema base del disco forense (eventos crudos normalizados y
-- plantillas de Drain3). Escriben los workers, leen inferencia, NLG y API del SOC.
--
-- En un volumen nuevo lo corre el entrypoint del servidor. Después, clickhouse-init
-- lo registra en siem.schema_migrations y no lo vuelve a aplicar.

CREATE DATABASE IF NOT EXISTS siem;

-- Un registro por evento normalizado (esquema tipo ECS). La plantilla no se repite
-- por evento: se guarda `log_key_hash` y el texto vive una sola vez en `log_keys`.
-- El TTL vigente es el de la migración 07, que reemplaza al de esta tabla.
CREATE TABLE IF NOT EXISTS siem.events
(
    event_id      UUID,
    event_time    DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    ingest_time   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(Delta, ZSTD(1)),
    host          LowCardinality(String),
    `user`        String,
    src_ip        String,
    dst_ip        String,
    src_port      UInt16,
    dst_port      UInt16,
    proto         LowCardinality(String),
    event_type    LowCardinality(String),
    raw_message   String CODEC(ZSTD(3)),
    log_key_hash  FixedString(40),          -- sha1 hex de la plantilla
    -- métricas de flujo (NF-*: IN_BYTES / OUT_BYTES)
    in_bytes      UInt64 DEFAULT 0,
    out_bytes     UInt64 DEFAULT 0,
    -- verdad de terreno de los datasets
    label         UInt8 DEFAULT 0,           -- 0 = benigno, 1 = ataque
    attack        LowCardinality(String) DEFAULT '',
    -- dataset de origen ('' = telemetría en vivo)
    dataset       LowCardinality(String) DEFAULT '',
    -- clase de evidencia: identity (P1) | host (P2) | network (P3) | appdb (P4), ADR-11
    pillar        LowCardinality(String) DEFAULT 'network'
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(event_time)
ORDER BY (host, event_time, event_id)
TTL toDateTime(event_time) + INTERVAL 90 DAY
SETTINGS index_granularity = 8192;

-- Índices de salto para las consultas por IP y por plantilla.
ALTER TABLE siem.events
    ADD INDEX IF NOT EXISTS idx_src_ip src_ip TYPE bloom_filter GRANULARITY 4;
ALTER TABLE siem.events
    ADD INDEX IF NOT EXISTS idx_dst_ip dst_ip TYPE bloom_filter GRANULARITY 4;
ALTER TABLE siem.events
    ADD INDEX IF NOT EXISTS idx_log_key log_key_hash TYPE bloom_filter GRANULARITY 4;

-- Diccionario de plantillas de Drain3, una fila por hash. ReplacingMergeTree
-- absorbe las reinserciones del mismo hash. La migración 10 repite esta definición.
CREATE TABLE IF NOT EXISTS siem.log_keys
(
    log_key_hash  FixedString(40),
    template      String CODEC(ZSTD(3)),
    first_seen    DateTime64(3, 'UTC') DEFAULT now64(3),
    updated_at    DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY log_key_hash;

-- RESERVADA, sin productor ni consumidor: el loader del STGCN calcula las features
-- con SQL directo sobre siem.events (`fetch_node_features`).
CREATE TABLE IF NOT EXISTS siem.node_time_features
(
    node_id       String,                    -- id del nodo
    bucket        DateTime('UTC'),           -- inicio del bucket
    out_flows     UInt64 DEFAULT 0,
    in_flows      UInt64 DEFAULT 0,
    out_bytes     UInt64 DEFAULT 0,
    in_bytes      UInt64 DEFAULT 0,
    distinct_peers UInt32 DEFAULT 0,
    novel_edges   UInt32 DEFAULT 0           -- aristas novedosas incidentes
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMMDD(bucket)
ORDER BY (node_id, bucket)
TTL bucket + INTERVAL 30 DAY;
