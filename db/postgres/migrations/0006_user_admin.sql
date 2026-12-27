-- PostgreSQL 0006: administración de usuarios desde Configuración.
--
--   must_change_password  clave temporal: la API bloquea todo hasta que se cambia
--                         (services/soc_api/rbac.py)
--   password_changed_at   última rotación de la clave
--
-- También fija la credencial inicial del administrador, admin / admin.

BEGIN;

ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at  TIMESTAMPTZ;

COMMENT ON COLUMN users.must_change_password IS
    'Clave temporal puesta por un administrador: la API sólo deja cambiarla '
    'hasta que el usuario la rota (bloqueo en rbac.current_user).';
COMMENT ON COLUMN users.password_changed_at IS
    'Última rotación de la contraseña (auditoría). NULL = la sembró una migración.';

-- Quién creó la cuenta. Sin FK: la traza sobrevive a la baja del administrador.
ALTER TABLE users ADD COLUMN IF NOT EXISTS created_by TEXT;

-- Credencial inicial admin / admin. Es pública y el sistema no obliga a cambiarla: rotarla
-- en el primer ingreso (docs/despliegue.md §3.5).
-- El WHERE enumera los hashes sembrados por 0001 y 0004: nunca pisa una clave cambiada
-- por el administrador.
UPDATE users
   SET password_hash = 'pbkdf2_sha256$600000$0fK+zguc76Lu9PxkoYvQfQ==$6HYj7snhpPOb0hbX+vjYydbatoYdTiP9bG+3DaY72bA=',
       must_change_password = FALSE
 WHERE username = 'admin'
   AND password_hash IN (
       'dev-not-a-real-hash',
       'pbkdf2_sha256$600000$9zDUbJ7KtXoWr8P+QC7MuA==$1VERyUGbTIbYoZnIcWun9jgK4mcjlQm4fItz98/zGfg='
   );

-- Orden alfabético del directorio de usuarios activos.
CREATE INDEX IF NOT EXISTS idx_users_full_name ON users (full_name) WHERE is_active;

COMMIT;
