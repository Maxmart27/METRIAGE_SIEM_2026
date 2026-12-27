-- Reparación manual e IRREVERSIBLE: borra tres tablas sin uso de volúmenes viejos.
-- Ninguna migración vigente las crea y ningún código las lee ni las escribe.
-- No es una migración y el aplicador no lee `repairs/`.
--
-- PRECONDICIÓN: haber corrido `2026-10-16_log_keys_desde_embeddings.sql`, que copia las
-- plantillas desde `log_key_embeddings`. Borrarla antes las pierde. Tiene que dar 0, o
-- sólo eventos sin log key:
--   SELECT count() FROM siem.events
--   WHERE log_key_hash NOT IN (SELECT log_key_hash FROM siem.log_keys)
--
--   docker compose exec -T clickhouse clickhouse-client --multiquery < <este archivo>

DROP TABLE IF EXISTS siem.log_key_embeddings;
DROP TABLE IF EXISTS siem.node_semantic_profile;
DROP TABLE IF EXISTS siem.node_template_profile;
