-- ClickHouse 07: procedencia de cada evento y retención de un año (ADR-26).
--
--   received_at    reloj del gateway al recibirlo. event_time lo declara el agente e
--                  ingest_time es el de ClickHouse. NULL = no pasó por el gateway
--   agent_id       id de la clave de agente, o `compartida` para la clave compartida
--   stream_id      posición en la cola de Redis. El `event_id` se deriva de ella, así
--                  que un reproceso no duplica
--   content_sha256 SHA-256 del sobre, calculado por el gateway
--   envelope       el sobre tal como se admitió, para poder recalcular la huella
--
-- El plazo corre desde `ingest_time` (reloj del servidor) y no desde `event_time`, que
-- elige el agente: un evento fechado en el pasado vencería apenas llega. Son 365 días
-- (PCI DSS 10.5.1 pide 12 meses). El corpus (con `dataset`) no vence.

ALTER TABLE siem.events ADD COLUMN IF NOT EXISTS received_at Nullable(DateTime64(3, 'UTC'));
ALTER TABLE siem.events ADD COLUMN IF NOT EXISTS agent_id LowCardinality(String) DEFAULT '';
ALTER TABLE siem.events ADD COLUMN IF NOT EXISTS stream_id String DEFAULT '';
ALTER TABLE siem.events ADD COLUMN IF NOT EXISTS content_sha256 String DEFAULT '';
ALTER TABLE siem.events ADD COLUMN IF NOT EXISTS envelope String DEFAULT '' CODEC(ZSTD(3));

-- Sólo cambia metadatos: alarga la retención, no hay partes que reescribir.
SET materialize_ttl_after_modify = 0;

ALTER TABLE siem.events
    MODIFY TTL toDateTime(ingest_time) + INTERVAL 365 DAY DELETE WHERE dataset = '';
