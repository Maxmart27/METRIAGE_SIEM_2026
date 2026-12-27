-- PostgreSQL 0021: huella de cada decisión del sistema y del analista (ADR-26).
--
-- `alerts`, `alert_resolutions` y `explanations` cambian con el tiempo. Cuando cambia una
-- columna de decisión, un trigger asienta en `audit_log` (encadenado, 0017) la huella SHA-256
-- de esa versión, la operación y quién la escribió (`application_name` y rol de la sesión):
--
--   evidence.<tabla>.insert | update | delete | truncate | baseline
--
-- `services/common/custodia.py` recalcula cada huella y la compara con la última asentada:
-- un cambio hecho con el trigger apagado no coincide. Usa su propia consulta y su propia
-- lista de columnas, no estas funciones. Las columnas de flujo de trabajo (estado,
-- asignación, reobservaciones) no se asientan acá: las audita la API.
--
-- Forma canónica: el jsonb con las columnas de decisión, la hora en UTC y los reales con la
-- menor cantidad de dígitos exacta.

BEGIN;

SET LOCAL timezone = 'UTC';
SET LOCAL extra_float_digits = 1;

-- Qué columnas son decisión
CREATE TABLE IF NOT EXISTS evidencia_columnas (
    tabla    TEXT   PRIMARY KEY,
    columnas TEXT[] NOT NULL
);
COMMENT ON TABLE evidencia_columnas IS
    'Columnas de decisión de cada tabla asentada en la cadena de custodia (B2). '
    'El verificador tiene su propia copia: si difieren, lo reporta.';

INSERT INTO evidencia_columnas (tabla, columnas) VALUES
    ('alerts', ARRAY['id', 'created_at', 'window_start', 'window_end', 'score', 'severity',
                     'title', 'description', 'environment', 'mitre', 'target_nodes',
                     'target_edges', 'model_id', 'suppressed', 'suppressed_reason',
                     'severity_reason', 'prior_alert_id', 'auto_close_rule', 'dedup_key']),
    ('alert_resolutions', ARRAY['id', 'alert_id', 'analyst_id', 'verdict', 'notes',
                                'graduated_edges', 'confirmed_edges', 'resolved_at', 'auto',
                                'reviewed', 'reverted_at', 'reverted_by', 'revert_reason',
                                'approved_by']),
    ('explanations', ARRAY['id', 'alert_id', 'subgraph', 'features', 'nlg_text',
                           'generated_at', 'method', 'params', 'model_version',
                           'feature_attribution'])
ON CONFLICT (tabla) DO UPDATE SET columnas = EXCLUDED.columnas;

-- Huella
CREATE OR REPLACE FUNCTION evidencia_huella(fila jsonb, columnas text[])
RETURNS text
LANGUAGE sql IMMUTABLE
AS $$
    SELECT encode(sha256(convert_to(coalesce(
        (SELECT jsonb_object_agg(e.k, e.v)
         FROM jsonb_each(fila) AS e(k, v)
         WHERE e.k = ANY(columnas)),
        '{}'::jsonb)::text, 'UTF8')), 'hex')
$$;

-- Asiento
-- SECURITY DEFINER: lo dispara cualquier rol, pero escribe como la dueña. Fija la zona y
-- los reales para que la sesión que dispara no cambie la forma canónica.
CREATE OR REPLACE FUNCTION evidencia_asentar() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
SET timezone = 'UTC'
SET extra_float_digits = 1
AS $$
DECLARE
    cols   text[];
    fila   jsonb;
    actor  text := coalesce(nullif(current_setting('application_name', true), ''),
                            session_user::text);
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        INSERT INTO public.audit_log (actor, action, target, payload, outcome)
        VALUES (actor, 'evidence.' || TG_TABLE_NAME || '.truncate', NULL,
                jsonb_build_object('db_user', session_user::text), 'success');
        RETURN NULL;
    END IF;

    SELECT columnas INTO cols FROM public.evidencia_columnas WHERE tabla = TG_TABLE_NAME;
    IF cols IS NULL THEN
        RAISE EXCEPTION 'evidencia: la tabla % no tiene columnas de decisión', TG_TABLE_NAME;
    END IF;

    IF TG_OP = 'DELETE' THEN
        fila := to_jsonb(OLD);
    ELSE
        fila := to_jsonb(NEW);
        IF TG_OP = 'UPDATE'
           AND public.evidencia_huella(fila, cols) = public.evidencia_huella(to_jsonb(OLD), cols) THEN
            RETURN NULL;  -- cambió el flujo de trabajo, no la decisión
        END IF;
    END IF;

    INSERT INTO public.audit_log (actor, action, target, payload, outcome)
    VALUES (actor,
            'evidence.' || TG_TABLE_NAME || '.' || lower(TG_OP),
            fila ->> 'id',
            jsonb_build_object('huella', public.evidencia_huella(fila, cols),
                               'db_user', session_user::text),
            'success');
    RETURN NULL;
END;
$$;

-- Triggers
-- ENABLE ALWAYS: no los apaga `session_replication_role = replica`.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['alerts', 'alert_resolutions', 'explanations'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', t || '_evidencia', t);
        EXECUTE format(
            'CREATE TRIGGER %I AFTER INSERT OR UPDATE OR DELETE ON %I '
            'FOR EACH ROW EXECUTE FUNCTION evidencia_asentar()', t || '_evidencia', t);
        EXECUTE format('ALTER TABLE %I ENABLE ALWAYS TRIGGER %I', t, t || '_evidencia');
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', t || '_evidencia_truncate', t);
        EXECUTE format(
            'CREATE TRIGGER %I AFTER TRUNCATE ON %I '
            'FOR EACH STATEMENT EXECUTE FUNCTION evidencia_asentar()',
            t || '_evidencia_truncate', t);
        EXECUTE format('ALTER TABLE %I ENABLE ALWAYS TRIGGER %I', t, t || '_evidencia_truncate');
    END LOOP;
END;
$$;

-- Línea de base
-- Asienta las filas existentes que no tienen ninguna huella.
INSERT INTO audit_log (actor, action, target, payload, outcome)
SELECT 'migracion:0021', 'evidence.alerts.baseline', a.id::text,
       jsonb_build_object('huella', evidencia_huella(to_jsonb(a), c.columnas)), 'success'
FROM alerts a, evidencia_columnas c
WHERE c.tabla = 'alerts'
  AND NOT EXISTS (SELECT 1 FROM audit_log l
                  WHERE l.action LIKE 'evidence.alerts.%' AND l.target = a.id::text)
ORDER BY a.id;

INSERT INTO audit_log (actor, action, target, payload, outcome)
SELECT 'migracion:0021', 'evidence.alert_resolutions.baseline', r.id::text,
       jsonb_build_object('huella', evidencia_huella(to_jsonb(r), c.columnas)), 'success'
FROM alert_resolutions r, evidencia_columnas c
WHERE c.tabla = 'alert_resolutions'
  AND NOT EXISTS (SELECT 1 FROM audit_log l
                  WHERE l.action LIKE 'evidence.alert_resolutions.%' AND l.target = r.id::text)
ORDER BY r.id;

INSERT INTO audit_log (actor, action, target, payload, outcome)
SELECT 'migracion:0021', 'evidence.explanations.baseline', x.id::text,
       jsonb_build_object('huella', evidencia_huella(to_jsonb(x), c.columnas)), 'success'
FROM explanations x, evidencia_columnas c
WHERE c.tabla = 'explanations'
  AND NOT EXISTS (SELECT 1 FROM audit_log l
                  WHERE l.action LIKE 'evidence.explanations.%' AND l.target = x.id::text)
ORDER BY x.id;

-- El verificador busca por prefijo de acción (`evidence.alerts.%`). Un LIKE necesita
-- text_pattern_ops: `idx_audit_action_ts` no le sirve.
CREATE INDEX IF NOT EXISTS idx_audit_action_patron
    ON audit_log (action text_pattern_ops, target);

-- Sólo la cuenta dueña cambia qué se asienta.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON evidencia_columnas FROM siem_app;
GRANT SELECT ON evidencia_columnas TO siem_app;

COMMIT;
