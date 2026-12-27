-- ClickHouse 11: fsync al insertar en las tablas de evidencia (ADR-32).
--
-- De fábrica, ClickHouse confirma un INSERT con los datos en el page cache. El worker
-- hace XACK apenas vuelve, así que una caída del host perdería filas que Redis ya no
-- tiene. La caída del contenedor sola no las pierde.
--
--   fsync_after_insert    la parte nueva llega a disco antes de que el INSERT vuelva
--   fsync_part_directory  también su directorio: sin esto la parte se puede descartar
--                         al arrancar
--
-- Cuesta unos milisegundos por INSERT.

ALTER TABLE siem.events
    MODIFY SETTING fsync_after_insert = 1, fsync_part_directory = 1;
ALTER TABLE siem.evidence_batches
    MODIFY SETTING fsync_after_insert = 1, fsync_part_directory = 1;
