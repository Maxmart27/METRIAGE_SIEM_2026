-- PostgreSQL 0016: bloqueo temporal de la cuenta tras intentos fallidos.
--
-- Al llegar a SOC_LOGIN_MAX_FAILURES intentos seguidos, la cuenta queda bloqueada
-- SOC_LOGIN_LOCKOUT_MIN minutos (PCI DSS 8.3.4: a lo sumo 10 intentos y al menos 30
-- minutos). La lógica está en `services/soc_api/bloqueo.py`.
--
-- Es una marca de tiempo y no un booleano: vence sola. Un administrador la limpia al
-- resetear la clave.

ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;

COMMENT ON COLUMN users.locked_until IS
    'Hasta cuándo el login rechaza la cuenta por intentos fallidos (A-3). NULL o '
    'pasado = no bloqueada. Lo pone POST /auth/login; lo limpian un login '
    'correcto fuera del bloqueo y el reseteo de clave del administrador.';
