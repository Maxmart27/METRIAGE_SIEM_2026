-- PostgreSQL 0025: fusión de alertas en un incidente y playbooks de respuesta.
--
--   Fusión     varias alertas se juntan en una principal. Las absorbidas pasan al estado
--              terminal `merged` y recuerdan el que tenían. La principal guarda su propia
--              evidencia en `merge_base` y sus columnas pasan a ser la unión del grupo con la
--              severidad máxima, así que un veredicto cubre a todas. Desagrupar es exacto
--              porque se recalcula (`services.common.fusion.reconsolidar`)
--   Playbooks  plantillas de pasos por técnica MITRE que edita el líder. Al marcar el primer
--              paso de una alerta, la plantilla se copia: editarla después no reescribe lo
--              hecho. Los textos son fijos, sin modelos generativos

BEGIN;

-- Fusión
INSERT INTO alert_statuses (name, display, ordinal, is_terminal) VALUES
    ('merged', 'FUSIONADA', 60, TRUE)
ON CONFLICT (name) DO UPDATE SET is_terminal = TRUE;

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS merged_into_id     BIGINT REFERENCES alerts(id);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS merged_at          TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS merged_by          INTEGER REFERENCES users(id);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS merged_prev_status TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS merge_base         JSONB;

COMMENT ON COLUMN alerts.merged_into_id IS
    'Principal que absorbió esta alerta (estado merged). NULL = no está fusionada.';
COMMENT ON COLUMN alerts.merged_prev_status IS
    'Estado que tenía al fusionarse: vuelve a él si se desagrupa.';
COMMENT ON COLUMN alerts.merge_base IS
    'Sólo en una principal: su propia evidencia {target_nodes, target_edges, mitre, severity}. '
    'Sus columnas son la unión con las absorbidas.';

-- Una alerta está en `merged` si y sólo si tiene principal.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_fusion_coherente') THEN
        ALTER TABLE alerts ADD CONSTRAINT alerts_fusion_coherente
            CHECK ((status = 'merged') = (merged_into_id IS NOT NULL));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_no_se_absorbe_a_si_misma') THEN
        ALTER TABLE alerts ADD CONSTRAINT alerts_no_se_absorbe_a_si_misma
            CHECK (merged_into_id IS DISTINCT FROM id);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_alerts_fusionadas
    ON alerts (merged_into_id) WHERE merged_into_id IS NOT NULL;

-- La deduplicación busca la principal viva que contiene al activo
-- (`scoring._FIND_DUPLICATE_SQL`).
CREATE INDEX IF NOT EXISTS idx_alerts_principales_nodos
    ON alerts USING gin (target_nodes) WHERE merge_base IS NOT NULL;

-- Playbooks
-- `steps`: [{key, phase, text}], con `phase` en contencion, investigacion, erradicacion o
-- cierre. El contenido lo valida la API.
CREATE TABLE IF NOT EXISTS playbooks (
    id         SERIAL      PRIMARY KEY,
    name       TEXT        NOT NULL UNIQUE CHECK (length(btrim(name)) BETWEEN 1 AND 80),
    techniques TEXT[]      NOT NULL DEFAULT '{}',
    is_generic BOOLEAN     NOT NULL DEFAULT FALSE,
    active     BOOLEAN     NOT NULL DEFAULT TRUE,
    steps      JSONB       NOT NULL CHECK (
                   jsonb_typeof(steps) = 'array' AND jsonb_array_length(steps) BETWEEN 1 AND 30
               ),
    version    INTEGER     NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT,
    -- sin técnicas y sin ser el genérico, no le tocaría a ninguna alerta
    CONSTRAINT playbooks_con_tecnicas CHECK (is_generic OR cardinality(techniques) > 0)
);
-- Un solo genérico, para las alertas sin una técnica con playbook.
CREATE UNIQUE INDEX IF NOT EXISTS uq_playbooks_un_generico ON playbooks (is_generic)
    WHERE is_generic;

COMMENT ON TABLE playbooks IS
    'Guías de respuesta por técnica MITRE (prefijo: T1021 cubre T1021.002). Las edita el líder.';

-- Copia de la plantilla que rige para una alerta, fijada al marcar el primer paso.
CREATE TABLE IF NOT EXISTS alert_playbooks (
    alert_id    BIGINT      NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    playbook_id INTEGER     NOT NULL REFERENCES playbooks(id),
    version     INTEGER     NOT NULL,
    name        TEXT        NOT NULL,
    steps       JSONB       NOT NULL,
    frozen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (alert_id, playbook_id)
);

CREATE TABLE IF NOT EXISTS alert_playbook_steps (
    alert_id    BIGINT      NOT NULL,
    playbook_id INTEGER     NOT NULL,
    step_key    TEXT        NOT NULL,
    done_by     INTEGER     NOT NULL REFERENCES users(id),
    done_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (alert_id, playbook_id, step_key),
    FOREIGN KEY (alert_id, playbook_id)
        REFERENCES alert_playbooks (alert_id, playbook_id) ON DELETE CASCADE
);

-- Contenido inicial: uno por técnica que emite `services/inference/mitre.py` y el genérico.
INSERT INTO playbooks (name, techniques, is_generic, steps, updated_by) VALUES
('Movimiento lateral', ARRAY['T1021'], FALSE, '[
  {"key": "s1", "phase": "contencion", "text": "Restringir las conexiones salientes del host de origen hacia el segmento afectado."},
  {"key": "s2", "phase": "contencion", "text": "Bloquear temporalmente el servicio remoto usado (SMB, RDP, SSH o WinRM) entre los pares señalados."},
  {"key": "s3", "phase": "investigacion", "text": "Revisar en el grafo del incidente las conexiones nuevas del activo y sus pares."},
  {"key": "s4", "phase": "investigacion", "text": "Buscar en los logs de la ventana las autenticaciones y ejecuciones asociadas a esas conexiones."},
  {"key": "s5", "phase": "investigacion", "text": "Confirmar con el responsable del activo si la conexión responde a una tarea autorizada."},
  {"key": "s6", "phase": "erradicacion", "text": "Rotar las credenciales usadas en la conexión y cerrar las sesiones abiertas."},
  {"key": "s7", "phase": "cierre", "text": "Registrar el veredicto: falso positivo si la conexión es legítima, amenaza confirmada si no."}
]'::jsonb, 'migracion-0025'),
('Uso de cuentas válidas', ARRAY['T1078'], FALSE, '[
  {"key": "s1", "phase": "contencion", "text": "Forzar el cambio de clave de la cuenta involucrada o suspenderla mientras se investiga."},
  {"key": "s2", "phase": "investigacion", "text": "Revisar los inicios de sesión de la cuenta en otros hosts durante la ventana."},
  {"key": "s3", "phase": "investigacion", "text": "Verificar con el titular de la cuenta o su responsable si el acceso fue propio."},
  {"key": "s4", "phase": "erradicacion", "text": "Revocar las sesiones y los tokens activos de la cuenta."},
  {"key": "s5", "phase": "cierre", "text": "Documentar el origen del acceso y registrar el veredicto."}
]'::jsonb, 'migracion-0025'),
('Ejecución por el usuario', ARRAY['T1204'], FALSE, '[
  {"key": "s1", "phase": "contencion", "text": "Aislar el host donde se ejecutó el binario."},
  {"key": "s2", "phase": "investigacion", "text": "Identificar el binario (ruta y hash) y su proceso padre en los logs."},
  {"key": "s3", "phase": "investigacion", "text": "Buscar el mismo binario en otros hosts del grafo."},
  {"key": "s4", "phase": "erradicacion", "text": "Eliminar el binario y los mecanismos de persistencia asociados."},
  {"key": "s5", "phase": "cierre", "text": "Registrar el veredicto; si el binario es legítimo, conservar el activo con su razón."}
]'::jsonb, 'migracion-0025'),
('Acceso a repositorios de información', ARRAY['T1213'], FALSE, '[
  {"key": "s1", "phase": "contencion", "text": "Restringir el acceso del cliente al recurso o endpoint consultado."},
  {"key": "s2", "phase": "investigacion", "text": "Revisar qué datos se pidieron y en qué volumen durante la ventana."},
  {"key": "s3", "phase": "investigacion", "text": "Confirmar si el cliente tenía autorización para ese recurso."},
  {"key": "s4", "phase": "erradicacion", "text": "Revocar los permisos indebidos sobre el recurso."},
  {"key": "s5", "phase": "cierre", "text": "Evaluar si corresponde notificar una fuga de datos y registrar el veredicto."}
]'::jsonb, 'migracion-0025'),
('Descubrimiento de servicios de red', ARRAY['T1046'], FALSE, '[
  {"key": "s1", "phase": "contencion", "text": "Limitar las conexiones del host de origen hacia los segmentos explorados."},
  {"key": "s2", "phase": "investigacion", "text": "Revisar cuántos pares y puertos contactó el host en la ventana."},
  {"key": "s3", "phase": "investigacion", "text": "Verificar si hay un escaneo autorizado (inventario o gestión de vulnerabilidades)."},
  {"key": "s4", "phase": "erradicacion", "text": "Si no está autorizado, tratar el host como comprometido y escalar al líder."},
  {"key": "s5", "phase": "cierre", "text": "Registrar el veredicto con el resultado de la verificación."}
]'::jsonb, 'migracion-0025'),
('Guía general', ARRAY[]::text[], TRUE, '[
  {"key": "s1", "phase": "contencion", "text": "Evaluar si el activo debe aislarse mientras se investiga."},
  {"key": "s2", "phase": "investigacion", "text": "Leer la justificación y las variables que más pesaron en el análisis IA."},
  {"key": "s3", "phase": "investigacion", "text": "Revisar los logs relacionados de la ventana del incidente."},
  {"key": "s4", "phase": "cierre", "text": "Registrar el veredicto con notas que expliquen la decisión."}
]'::jsonb, 'migracion-0025')
ON CONFLICT (name) DO NOTHING;

-- Permiso
INSERT INTO permissions (name, description) VALUES
    ('playbooks:manage', 'Crear y editar los playbooks de respuesta')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'lead' AND p.name = 'playbooks:manage'
ON CONFLICT DO NOTHING;

COMMIT;
