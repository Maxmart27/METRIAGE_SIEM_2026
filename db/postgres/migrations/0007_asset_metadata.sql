-- PostgreSQL 0007: ficha del activo y notas de una conexión, editables desde el grafo.
--
-- No viven en Neo4j porque el nodo se poda por inactividad (ADR-8) y la ficha tiene que
-- sobrevivirlo, y porque anotar una conexión ahí obligaría a crear aristas que el modelo
-- leería como actividad.

-- `asset_id` es el id del nodo en el grafo: una IP o `tipo::nombre`.
CREATE TABLE IF NOT EXISTS asset_metadata (
    asset_id     TEXT PRIMARY KEY,
    -- nombre legible, tiene prioridad sobre el de Neo4j
    display_name TEXT,
    -- rol funcional, texto libre
    role         TEXT,
    -- criticidad de negocio: alta, media o baja (texto libre). Entra en la severidad base
    criticality  TEXT,
    -- quién responde por el activo
    owner        TEXT,
    -- usuario del SOC que le hace seguimiento
    assigned_to  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    notes        TEXT,
    updated_by   TEXT,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE asset_metadata IS
    'Contexto empresarial del activo, editable desde el grafo. Sobrevive al '
    'TTL de la capa de actividad de Neo4j.';

-- Nota sobre una conexión. El par se guarda normalizado (src <= dst): A-B y B-A son la
-- misma.
CREATE TABLE IF NOT EXISTS edge_metadata (
    src        TEXT NOT NULL,
    dst        TEXT NOT NULL,
    notes      TEXT,
    -- etiqueta libre del analista
    label      TEXT,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (src, dst),
    CONSTRAINT edge_metadata_normalizada CHECK (src <= dst)
);

COMMENT ON TABLE edge_metadata IS
    'Notas del analista sobre una conexión. El par va normalizado (src <= dst): '
    'la relación es no dirigida.';
