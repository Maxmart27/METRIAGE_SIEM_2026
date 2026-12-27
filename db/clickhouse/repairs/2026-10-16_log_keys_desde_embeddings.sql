-- Reparación manual: copia las plantillas de Drain3 de `log_key_embeddings` a `log_keys`.
-- No es una migración y el aplicador no lee `repairs/`.
--
--   docker compose exec -T clickhouse clickhouse-client --multiquery < <este archivo>
--
-- Sólo para volúmenes cuya 01 creó `log_key_embeddings` en lugar de `log_keys`. Sin la
-- copia, la Búsqueda muestra sin plantilla los eventos de entonces. Requiere la
-- migración 10. En un volumen nuevo falla con UNKNOWN_TABLE sin tocar nada.
--
-- El hash es el mismo en las dos tablas (`templating.log_key_hash`). Idempotente: copia
-- sólo los hashes que faltan y no pisa los existentes. No borra la tabla de origen.
--
-- Comprobación (lo que quede son eventos sin log key):
--   SELECT count() FROM siem.events
--   WHERE log_key_hash NOT IN (SELECT log_key_hash FROM siem.log_keys)

INSERT INTO siem.log_keys (log_key_hash, template, first_seen, updated_at)
SELECT log_key_hash, template, first_seen, updated_at
FROM siem.log_key_embeddings FINAL
WHERE log_key_hash NOT IN (SELECT log_key_hash FROM siem.log_keys);
