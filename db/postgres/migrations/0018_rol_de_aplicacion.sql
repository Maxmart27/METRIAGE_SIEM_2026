-- PostgreSQL 0018: `siem_app`, el rol de los servicios, sin superusuario.
--
-- POSTGRES_USER es superusuario en la imagen oficial: un servicio comprometido podría
-- desactivar los triggers de `audit_log` o ejecutar comandos con COPY … TO PROGRAM.
--
-- `siem_app` no es dueño de nada, lee y escribe las tablas de trabajo, en `audit_log` sólo
-- agrega y no escribe `audit_chain_head` ni `schema_migrations`.
--
-- Nace sin login. `apply_migrations.sh` se lo da si POSTGRES_APP_PASSWORD está definida. Si
-- no, los servicios usan la cuenta dueña y la API del SOC lo avisa al arrancar.
--
-- Una tabla de evidencia tiene que recortar en su propia migración los DEFAULT PRIVILEGES
-- de abajo.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siem_app') THEN
        CREATE ROLE siem_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO siem_app', current_database());
END $$;

GRANT USAGE ON SCHEMA public TO siem_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO siem_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO siem_app;

-- La auditoría es de sólo agregar.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM siem_app;
-- La cabeza de la cadena la escribe sólo el trigger (SECURITY DEFINER).
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_chain_head FROM siem_app;
-- Qué migraciones se aplicaron lo decide `postgres-init`, no un servicio.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON schema_migrations FROM siem_app;

-- Tablas y secuencias que creen las migraciones siguientes.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO siem_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO siem_app;

COMMENT ON ROLE siem_app IS
    'Rol de los servicios (B1c): sin superusuario, sin ser dueño de nada, y con '
    'audit_log de sólo agregar. Login sólo si POSTGRES_APP_PASSWORD está definida.';
