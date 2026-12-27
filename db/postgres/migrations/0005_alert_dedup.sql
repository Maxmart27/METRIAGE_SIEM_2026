-- PostgreSQL 0005: deduplicación de alertas por activo.
--
-- La inferencia corre sobre una ventana deslizante: con intervalo de 60 s y ventana de
-- 5 min, el mismo tráfico se puntúa unas cinco veces. Hay una alerta viva por activo
-- dentro de una ventana de enfriamiento, y las reobservaciones la actualizan.
--
-- Sin índice UNIQUE a propósito: un activo puede volver a alertar cuando su incidente
-- se cerró.

BEGIN;

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS dedup_key    TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS occurrences  INTEGER NOT NULL DEFAULT 1;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();

COMMENT ON COLUMN alerts.dedup_key IS
    'Activo al que pertenece la alerta (target_nodes[0]); agrupa reobservaciones.';
COMMENT ON COLUMN alerts.occurrences IS
    'Cuántas ventanas de inferencia consecutivas reobservaron el mismo incidente.';
COMMENT ON COLUMN alerts.last_seen_at IS
    'Última ventana en la que se reobservó (created_at es la primera detección).';

-- Completa las alertas existentes.
UPDATE alerts SET dedup_key = target_nodes->>0
 WHERE dedup_key IS NULL AND jsonb_array_length(target_nodes) > 0;

UPDATE alerts SET last_seen_at = created_at
 WHERE last_seen_at < created_at;

-- La búsqueda de la alerta a actualizar toma la más reciente de cada `dedup_key`.
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts (dedup_key, created_at DESC);

COMMIT;
