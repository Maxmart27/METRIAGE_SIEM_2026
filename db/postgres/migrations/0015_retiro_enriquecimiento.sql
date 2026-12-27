-- PostgreSQL 0015: elimina `enrichment_results`.
--
-- El sistema no consulta fuentes externas de reputación, así que la tabla no tiene uso. En
-- una base nueva nunca existió y el DROP no hace nada. Las filas `enrich.lookup` que haya en
-- `audit_log` se conservan: la auditoría es de sólo agregar.

DROP TABLE IF EXISTS enrichment_results;

-- Filtros de la auditoría por acción y fecha.
CREATE INDEX IF NOT EXISTS idx_audit_action_ts
    ON audit_log (action, ts DESC);
