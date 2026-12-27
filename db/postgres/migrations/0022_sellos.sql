-- PostgreSQL 0022: sellos de época firmados (ADR-26, docs/custodia.md).
--
-- El sellador (`services/evidence_sealer`) firma con Ed25519 una declaración con la cabeza
-- de `audit_log` y las raíces de Merkle de los lotes de la época. Cada una lleva la huella
-- de la anterior.
--
--   evidence_keys            claves públicas (la privada sólo la tiene el sellador)
--   evidence_seals           un sello por época: declaración, huella, firma y token RFC 3161
--                            si hay una TSA interna
--   evidence_sealed_batches  índice de qué sello cubre cada lote. Vale la declaración firmada
--
-- De sólo agregar, por triggers y por permisos. Quien controle la base puede borrar sellos,
-- pero no fabricarlos: la verificación usa las claves del acta de la ceremonia, no las de
-- esta tabla.

BEGIN;

CREATE TABLE IF NOT EXISTS evidence_keys (
    key_id     TEXT        PRIMARY KEY,
    algorithm  TEXT        NOT NULL DEFAULT 'ed25519',
    public_key TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS evidence_seals (
    seq              BIGINT      PRIMARY KEY,
    sealed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    desde            TIMESTAMPTZ NOT NULL,
    hasta            TIMESTAMPTZ NOT NULL,
    audit_seq        BIGINT,
    audit_hash       TEXT,
    batches          INTEGER     NOT NULL,
    statement        TEXT        NOT NULL,
    statement_sha256 TEXT        NOT NULL,
    prev_sha256      TEXT,
    key_id           TEXT        NOT NULL REFERENCES evidence_keys(key_id),
    signature        TEXT        NOT NULL,
    -- respuesta RFC 3161 de la TSA interna, en base64 (NULL = sin TSA configurada)
    tsa_token        TEXT,
    CONSTRAINT evidence_seals_cadena CHECK (seq = 1 OR prev_sha256 IS NOT NULL),
    CONSTRAINT evidence_seals_epoca CHECK (hasta > desde)
);
CREATE INDEX IF NOT EXISTS idx_evidence_seals_hasta ON evidence_seals (hasta);

CREATE TABLE IF NOT EXISTS evidence_sealed_batches (
    batch_id TEXT   PRIMARY KEY,
    seal_seq BIGINT NOT NULL REFERENCES evidence_seals(seq)
);

COMMENT ON TABLE evidence_seals IS
    'Sellos de época firmados con Ed25519 (B3, ADR-26). Sólo agregar.';

-- Sólo agregar
CREATE OR REPLACE FUNCTION evidencia_solo_agregar() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% es de sólo agregar: % no permitido', TG_TABLE_NAME, TG_OP;
END;
$$;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['evidence_keys', 'evidence_seals', 'evidence_sealed_batches'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', t || '_solo_agregar', t);
        EXECUTE format(
            'CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I '
            'FOR EACH ROW EXECUTE FUNCTION evidencia_solo_agregar()', t || '_solo_agregar', t);
        EXECUTE format('ALTER TABLE %I ENABLE ALWAYS TRIGGER %I', t, t || '_solo_agregar');
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', t || '_sin_truncate', t);
        EXECUTE format(
            'CREATE TRIGGER %I BEFORE TRUNCATE ON %I '
            'FOR EACH STATEMENT EXECUTE FUNCTION audit_log_sin_truncate()', t || '_sin_truncate', t);
        EXECUTE format('ALTER TABLE %I ENABLE ALWAYS TRIGGER %I', t, t || '_sin_truncate');
    END LOOP;
END;
$$;

-- Permisos
REVOKE UPDATE, DELETE, TRUNCATE ON evidence_keys, evidence_seals, evidence_sealed_batches
    FROM siem_app;
GRANT SELECT, INSERT ON evidence_keys, evidence_seals, evidence_sealed_batches TO siem_app;

COMMIT;
