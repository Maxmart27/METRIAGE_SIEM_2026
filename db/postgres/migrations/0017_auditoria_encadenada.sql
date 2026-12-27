-- PostgreSQL 0017: `audit_log` encadenado, cada fila sella la anterior (ADR-26).
--
-- No hace la tabla imposible de tocar, porque quien administra la base siempre puede: hace
-- evidente que se tocó.
--
-- 1. Cadena. Un trigger BEFORE INSERT numera la fila (`chain_seq`) y calcula
--      row_hash = sha256(prev_hash || audit_log_canonica(fila))
--    Modificar, borrar o intercalar una fila rompe los eslabones siguientes. El sellador
--    ancla la cabeza (`audit_chain_head`) fuera de la base, que es lo que vuelve detectable
--    una reescritura completa.
-- 2. Génesis. Las filas previas no se reescriben: las sella una sola huella, de la que
--    parte la primera fila encadenada.
-- 3. Origen y resultado de cada acción (PCI DSS 10.2.2, NIST AU-3).
-- 4. TRUNCATE bloqueado y triggers ENABLE ALWAYS, que disparan aunque la sesión ponga
--    `session_replication_role = replica`.
--
-- La forma canónica antepone el largo a cada campo, así que dos filas distintas no comparten
-- forma. `services/common/audit_chain.py` la recalcula en Python sin usar estas funciones.

BEGIN;

-- Los INSERT que lleguen mientras se fija el génesis esperan al COMMIT y ya se encadenan.
LOCK TABLE audit_log IN SHARE ROW EXCLUSIVE MODE;

ALTER TABLE audit_log
    ADD COLUMN IF NOT EXISTS source_ip     TEXT,
    ADD COLUMN IF NOT EXISTS forwarded_for TEXT,
    ADD COLUMN IF NOT EXISTS user_agent    TEXT,
    ADD COLUMN IF NOT EXISTS outcome       TEXT,
    ADD COLUMN IF NOT EXISTS chain_seq     BIGINT,
    ADD COLUMN IF NOT EXISTS prev_hash     TEXT,
    ADD COLUMN IF NOT EXISTS row_hash      TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_log_outcome_valido') THEN
        ALTER TABLE audit_log ADD CONSTRAINT audit_log_outcome_valido
            CHECK (outcome IS NULL OR outcome IN ('success', 'failure', 'denied'));
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_chain_seq ON audit_log (chain_seq);

COMMENT ON COLUMN audit_log.source_ip IS
    'Quién abrió la conexión con la API (el par TCP). Detrás de nginx es el proxy.';
COMMENT ON COLUMN audit_log.forwarded_for IS
    'IP del cliente que declara el proxy (X-Real-IP). Declarada, no verificada.';
COMMENT ON COLUMN audit_log.outcome IS
    'success | failure | denied. NULL = el emisor no lo declaró (servicios internos).';
COMMENT ON COLUMN audit_log.chain_seq IS
    'Posición en la cadena de hashes. NULL = fila anterior a 0017 (la sella el génesis).';

-- Forma canónica de una fila: cada campo como <largo>:<valor>.
CREATE OR REPLACE FUNCTION audit_log_canonica(
    p_id BIGINT, p_ts TIMESTAMPTZ, p_actor TEXT, p_action TEXT, p_target TEXT,
    p_payload JSONB, p_source_ip TEXT, p_forwarded_for TEXT, p_user_agent TEXT,
    p_outcome TEXT
) RETURNS TEXT LANGUAGE sql STABLE AS $$
    SELECT string_agg(length(c)::text || ':' || c, '' ORDER BY i)
    FROM unnest(ARRAY[
        p_id::text,
        to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        coalesce(p_actor, ''),
        p_action,
        coalesce(p_target, ''),
        p_payload::text,
        coalesce(p_source_ip, ''),
        coalesce(p_forwarded_for, ''),
        coalesce(p_user_agent, ''),
        coalesce(p_outcome, '')
    ]) WITH ORDINALITY AS t(c, i)
$$;

-- Cabeza de la cadena: una sola fila.
CREATE TABLE IF NOT EXISTS audit_chain_head (
    id             SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    genesis_hash   TEXT        NOT NULL,
    genesis_count  BIGINT      NOT NULL,
    genesis_max_id BIGINT,
    last_seq       BIGINT      NOT NULL DEFAULT 0,
    last_hash      TEXT        NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE audit_chain_head IS
    'Último eslabón de la cadena de audit_log (0017). genesis_* sella las filas '
    'anteriores a la cadena; last_seq/last_hash avanzan de a uno con cada INSERT.';

-- Génesis: hash de los hashes de cada fila anterior, en orden de id.
INSERT INTO audit_chain_head (id, genesis_hash, genesis_count, genesis_max_id, last_seq, last_hash)
SELECT 1, g.h, g.n, g.max_id, 0, g.h
FROM (
    SELECT encode(sha256(convert_to(
               'audit_log:genesis:' || coalesce(string_agg(
                   encode(sha256(convert_to(audit_log_canonica(
                       id, ts, actor, action, target, payload,
                       source_ip, forwarded_for, user_agent, outcome), 'UTF8')), 'hex'),
                   '' ORDER BY id), ''),
               'UTF8')), 'hex') AS h,
           count(*) AS n,
           max(id) AS max_id
    FROM audit_log
    WHERE chain_seq IS NULL
) AS g
ON CONFLICT (id) DO NOTHING;

-- El eslabón. Se serializa con el candado de la cabeza y pisa lo que el INSERT traiga en
-- chain_seq, prev_hash y row_hash. SECURITY DEFINER: el rol de la aplicación no necesita
-- permisos sobre `audit_chain_head`. `search_path` fijo para que nadie reemplace
-- `audit_log_canonica` por otra.
CREATE OR REPLACE FUNCTION audit_log_encadenar() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    cabeza audit_chain_head%ROWTYPE;
BEGIN
    SELECT * INTO cabeza FROM audit_chain_head WHERE id = 1 FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit_chain_head vacía: falta aplicar la migración 0017';
    END IF;
    NEW.chain_seq := cabeza.last_seq + 1;
    NEW.prev_hash := cabeza.last_hash;
    NEW.row_hash := encode(sha256(convert_to(
        NEW.prev_hash || audit_log_canonica(
            NEW.id, NEW.ts, NEW.actor, NEW.action, NEW.target, NEW.payload,
            NEW.source_ip, NEW.forwarded_for, NEW.user_agent, NEW.outcome),
        'UTF8')), 'hex');
    UPDATE audit_chain_head
       SET last_seq = NEW.chain_seq, last_hash = NEW.row_hash, updated_at = now()
     WHERE id = 1;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_encadenar ON audit_log;
CREATE TRIGGER trg_audit_encadenar
    BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_encadenar();

-- TRUNCATE no dispara los triggers de fila.
CREATE OR REPLACE FUNCTION audit_log_sin_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% es append-only: TRUNCATE no permitido', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_no_truncate ON audit_log;
CREATE TRIGGER trg_audit_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_sin_truncate();

-- La cabeza sólo avanza de a un eslabón, y el génesis no cambia nunca.
CREATE OR REPLACE FUNCTION audit_chain_head_monotona() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE'
       OR NEW.genesis_hash   IS DISTINCT FROM OLD.genesis_hash
       OR NEW.genesis_count  IS DISTINCT FROM OLD.genesis_count
       OR NEW.genesis_max_id IS DISTINCT FROM OLD.genesis_max_id
       OR NEW.last_seq <> OLD.last_seq + 1 THEN
        RAISE EXCEPTION 'audit_chain_head sólo avanza un eslabón por INSERT en audit_log (%).', TG_OP;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_head_monotona ON audit_chain_head;
CREATE TRIGGER trg_audit_head_monotona
    BEFORE UPDATE OR DELETE ON audit_chain_head
    FOR EACH ROW EXECUTE FUNCTION audit_chain_head_monotona();

DROP TRIGGER IF EXISTS trg_audit_head_no_truncate ON audit_chain_head;
CREATE TRIGGER trg_audit_head_no_truncate
    BEFORE TRUNCATE ON audit_chain_head
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_sin_truncate();

ALTER TABLE audit_log ENABLE ALWAYS TRIGGER trg_audit_no_update;
ALTER TABLE audit_log ENABLE ALWAYS TRIGGER trg_audit_encadenar;
ALTER TABLE audit_log ENABLE ALWAYS TRIGGER trg_audit_no_truncate;
ALTER TABLE audit_chain_head ENABLE ALWAYS TRIGGER trg_audit_head_monotona;
ALTER TABLE audit_chain_head ENABLE ALWAYS TRIGGER trg_audit_head_no_truncate;

COMMIT;
