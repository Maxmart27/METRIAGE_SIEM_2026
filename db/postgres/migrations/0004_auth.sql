-- =====================================================================
-- 0004 — Autenticación real (JWT + contraseñas con hash)
-- =====================================================================
-- Hasta acá la identidad era la cabecera
-- `X-User` sin verificar. A partir de esta migración `POST /auth/login`
-- valida la contraseña contra un hash PBKDF2-HMAC-SHA256 (600k iteraciones)
-- y emite un JWT firmado localmente.
--
-- Idempotente: se puede aplicar sobre un volumen ya inicializado con
--   docker compose exec -T postgres psql -U siem -d siem < db/postgres/migrations/0004_auth.sql

BEGIN;

-- ---------------------------------------------------------------------
-- Columnas de ciclo de vida de la sesión
-- ---------------------------------------------------------------------
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at  TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_logins  INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_users_username_active ON users (username) WHERE is_active;

-- ---------------------------------------------------------------------
-- Contraseñas de los usuarios de desarrollo / demo
-- ---------------------------------------------------------------------
-- El WHERE sobre el literal 'dev-not-a-real-hash' hace la migración segura:
-- sólo pisa el placeholder que sembraron 0001/0002 y nunca una clave real
-- que alguien haya cambiado después.
--
--   admin                                        → la reemplaza 0006 (admin / admin)
--   jefe, mtorres, adiaz, rvega, pnovak, lchen,
--   analyst, viewer                              → Metriage.2026
--
-- Estas credenciales son de DESARROLLO y están publicadas en este
-- repositorio. En un despliegue real se cambian o se dan de baja (docs/despliegue.md §3.5).

UPDATE users
   SET password_hash = 'pbkdf2_sha256$600000$9zDUbJ7KtXoWr8P+QC7MuA==$1VERyUGbTIbYoZnIcWun9jgK4mcjlQm4fItz98/zGfg='
 WHERE password_hash = 'dev-not-a-real-hash'
   AND username = 'admin';

UPDATE users
   SET password_hash = 'pbkdf2_sha256$600000$Kq2xKvMab/hvN6TMFK4FPQ==$AIn8xgnARzYcfEf7Cqb4lCxopa/eR2AXhVZyKVCLzo0='
 WHERE password_hash = 'dev-not-a-real-hash'
   AND username <> 'admin';

-- ---------------------------------------------------------------------
-- Correos de los analistas sembrados en 0002 (la pantalla 2b los muestra)
-- ---------------------------------------------------------------------
UPDATE users SET email = username || '@corp.local'
 WHERE email IS NULL AND is_active;

COMMIT;
