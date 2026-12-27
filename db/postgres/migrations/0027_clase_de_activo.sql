-- PostgreSQL 0027: clase de un host o IP, lo que dibuja su nodo en el grafo.
--
-- La elige un analista de una lista cerrada. El rol de la ficha es texto libre y sólo alimenta
-- la clase SUGERIDA, que el lienzo dibuja tenue (`services/soc_api/clase_activo.py`).
--
-- Es presentación: no entra al scoring, al XAI ni a la adyacencia del modelo.

BEGIN;

ALTER TABLE asset_metadata ADD COLUMN IF NOT EXISTS clase TEXT;

-- La lista tiene que coincidir con la de la API y la del frontend
-- (`tests/test_clase_activo.py`).
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'asset_clase_valida'
    ) THEN
        ALTER TABLE asset_metadata
            ADD CONSTRAINT asset_clase_valida
            CHECK (clase IS NULL OR clase IN ('workstation', 'servidor', 'basedatos', 'red', 'otro'));
    END IF;
END $$;

COMMENT ON COLUMN asset_metadata.clase IS
    'Qué es el host o la IP, elegido por un analista de una lista cerrada (workstation, '
    'servidor, basedatos, red, otro). Sólo presentación: lo dibuja el grafo. NULL = sin '
    'elegir: el grafo dibuja tenue la clase que sugiere el rol.';

COMMIT;
