-- ClickHouse 09: bóveda de la preservación legal (ADR-26).
--
-- Al aprobarse una preservación (`legal_holds`, 0023 de PostgreSQL), la API del SOC copia:
--
--   siem.evidence_vault          los eventos preservados con su sobre y su huella
--   siem.evidence_vault_batches  la fila de cada lote que tocan, con su raíz
--   siem.evidence_vault_proofs   la prueba de inclusión de cada evento, calculada al
--                                copiar: cuando el resto del lote vence ya no se puede
--
-- No vence. Se purga sólo con el procedimiento de docs/custodia.md y la cuenta dueña.
-- ReplacingMergeTree por (hold_id, …): reintentar una aprobación no duplica.
--
-- La copia usa las columnas en común con `siem.events` y `siem.evidence_batches`: una
-- columna nueva no se preserva hasta que otra migración la agregue también acá.

CREATE TABLE IF NOT EXISTS siem.evidence_vault
ENGINE = ReplacingMergeTree
ORDER BY (hold_id, event_id)
AS SELECT toUInt64(0) AS hold_id, now64(3, 'UTC') AS copied_at, *
   FROM siem.events WHERE 0;

CREATE TABLE IF NOT EXISTS siem.evidence_vault_batches
ENGINE = ReplacingMergeTree
ORDER BY (hold_id, batch_id)
AS SELECT toUInt64(0) AS hold_id, * FROM siem.evidence_batches WHERE 0;

CREATE TABLE IF NOT EXISTS siem.evidence_vault_proofs
(
    hold_id     UInt64,
    event_id    UUID,
    batch_id    String,
    leaf_index  UInt32,
    tree_size   UInt32,
    -- camino de auditoría de RFC 6962, de la hoja a la raíz, en hex
    path        Array(String),
    merkle_root String
)
ENGINE = ReplacingMergeTree
ORDER BY (hold_id, event_id);
