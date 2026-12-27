-- PostgreSQL 0010: qué sirvió el motor de inferencia en su última pasada.
--
-- Un checkpoint puede estar promovido en `model_registry` y no servirse, porque su esquema
-- de features no coincide (ADR-12). Comprobarlo exige torch y el `.pt`, que la imagen de la
-- API del SOC no tiene: el motor publica y la pantalla lee.
--
-- El dato tiene hasta INFERENCE_INTERVAL_SEC de atraso. Sin fila, o con una vieja, la
-- pantalla informa que no hay observación del motor.

CREATE TABLE IF NOT EXISTS inference_engine_status (
    -- una sola fila: es el estado actual, no un historial
    id                    SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    engine                TEXT        NOT NULL,   -- 'stgcn' | 'baseline'
    served                BOOLEAN     NOT NULL,   -- ¿se está sirviendo un checkpoint?
    checkpoint            TEXT,                   -- ruta del .pt considerado; NULL = no había
    reason                TEXT,                   -- motivo del rechazo, COMPLETO; NULL si sirve
    schema_version        TEXT,                   -- esquema que declara el checkpoint
    schema_columns        INTEGER,                -- cuántas columnas declara
    window_schema_version TEXT        NOT NULL,   -- esquema vigente del loader
    window_columns        INTEGER     NOT NULL,   -- cuántas columnas tiene la ventana
    reporter              TEXT        NOT NULL,   -- quién escribió la fila
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE inference_engine_status IS
    'Lo que el motor de inferencia sirvió en su última pasada (T-26). Una sola fila: '
    'es estado, no historial. La escribe services/inference/runner.py con el veredicto '
    'de scoring.load_model_status() —la MISMA función que decide— y la lee GET /settings.';
COMMENT ON COLUMN inference_engine_status.reason IS
    'Mensaje completo de models.stgcn.assert_feature_schema: nombra las dos listas de '
    'columnas, que es el dato que hace falta para decidir si el checkpoint se reentrena '
    'o se descarta. No se recorta: la pantalla lo muestra, no lo esconde.';
COMMENT ON COLUMN inference_engine_status.checkpoint IS
    'Ruta del .pt que el motor consideró. Puede NO ser el promovido: STGCN_CHECKPOINT '
    'tiene prioridad sobre model_registry en scoring.load_model, y la pantalla compara.';
COMMENT ON COLUMN inference_engine_status.updated_at IS
    'Cuándo lo observó el motor. GET /settings deriva de acá la frescura: sin fila, o con '
    'una vieja, la respuesta es «sin observación», nunca «se está sirviendo».';
