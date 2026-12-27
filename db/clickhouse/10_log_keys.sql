-- ClickHouse 10: crea `siem.log_keys` en los volúmenes cuya 01 no la incluía.
--
-- clickhouse-init no vuelve a correr una migración registrada, así que un cambio en 01
-- no llega a un volumen existente. Sin esta tabla el worker falla en cada lote con
-- UNKNOWN_TABLE. En un volumen nuevo ya la creó 01 y esto no hace nada.
--
-- La definición tiene que ser idéntica a la de 01 (lo exige `tests/test_foundation.py`).
-- Una migración aplicada no se edita: el cambio va en una nueva.

CREATE TABLE IF NOT EXISTS siem.log_keys
(
    log_key_hash  FixedString(40),
    template      String CODEC(ZSTD(3)),
    first_seen    DateTime64(3, 'UTC') DEFAULT now64(3),
    updated_at    DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY log_key_hash;
