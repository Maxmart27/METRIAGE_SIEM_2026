-- PostgreSQL 0008: retención de activos por decisión del analista y plazos de poda (ADR-8).
--
-- Un activo conservado no se poda hasta que un analista lo da de baja. Conservar exige una
-- razón, y lo impone el CHECK además de la API. El resto se poda tras N días sin actividad,
-- con N editable por el SOC.

-- La decisión vive en PostgreSQL para sobrevivir a la poda del nodo. El mantenimiento la
-- proyecta a Neo4j como `n.retained` en cada pasada.
ALTER TABLE asset_metadata
    ADD COLUMN IF NOT EXISTS retained         BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS retention_reason TEXT,
    ADD COLUMN IF NOT EXISTS retained_by      TEXT,
    ADD COLUMN IF NOT EXISTS retained_at      TIMESTAMPTZ;

COMMENT ON COLUMN asset_metadata.retained IS
    'El analista lo declaró parte de la empresa: nunca se poda por inactividad.';
COMMENT ON COLUMN asset_metadata.retention_reason IS
    'Por qué se conserva. Sin razón no hay retención (ver CHECK).';

-- `ADD CONSTRAINT` no acepta IF NOT EXISTS.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'asset_retencion_con_razon'
    ) THEN
        ALTER TABLE asset_metadata
            ADD CONSTRAINT asset_retencion_con_razon
            CHECK (NOT retained OR retention_reason IS NOT NULL);
    END IF;
END $$;

-- El mantenimiento sólo consulta el conjunto conservado.
CREATE INDEX IF NOT EXISTS idx_asset_metadata_retained
    ON asset_metadata (asset_id) WHERE retained;

-- Plazos de la poda, editables desde Configuración → Retención.
ALTER TABLE soc_settings
    -- días sin actividad tras los que se poda un activo NO conservado
    ADD COLUMN IF NOT EXISTS node_inactivity_days      INTEGER NOT NULL DEFAULT 30,
    -- ídem para un nodo con [:CONFIRMADO_MALICIOSO], más corto a propósito
    ADD COLUMN IF NOT EXISTS malicious_inactivity_days INTEGER NOT NULL DEFAULT 3,
    -- TTL de las aristas de las cinco clases de actividad
    ADD COLUMN IF NOT EXISTS activity_ttl_days         INTEGER NOT NULL DEFAULT 3,
    -- intervalo de la poda, en minutos
    ADD COLUMN IF NOT EXISTS maintenance_interval_min  INTEGER NOT NULL DEFAULT 360;

COMMENT ON COLUMN soc_settings.malicious_inactivity_days IS
    'Un nodo confirmado malicioso dura MENOS que uno común: un password spray deja '
    'cientos de IPs externas confirmadas de un saque y conservarlas sería la '
    'explosión de grafo que prohíbe la restricción #3. Se mide desde la última '
    'actividad, así que un atacante todavía activo nunca se poda.';
COMMENT ON COLUMN soc_settings.activity_ttl_days IS
    'OJO: mueve la ventana de novedad estructural que consume la GNN (ADR-2/ADR-4).';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'soc_settings_retencion_positiva'
    ) THEN
        ALTER TABLE soc_settings
            ADD CONSTRAINT soc_settings_retencion_positiva
            CHECK (node_inactivity_days >= 1
               AND malicious_inactivity_days >= 1
               AND activity_ttl_days >= 1
               AND maintenance_interval_min >= 5);
    END IF;
END $$;
