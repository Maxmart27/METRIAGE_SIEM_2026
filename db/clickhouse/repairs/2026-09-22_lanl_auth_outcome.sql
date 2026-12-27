-- Reparación manual: completa `outcome` y `action` en filas de `lanl-auth` cargadas
-- antes de la migración 04. No es una migración y el aplicador no lee `repairs/`.
--
--   docker compose exec -T clickhouse clickhouse-client --multiquery < <este archivo>
--
-- Esas filas tienen los DEFAULT (unknown y vacío), y con ellos `p1_failed_logins` vale 0
-- en todo el corpus. `raw_message` conserva la cadena de la que el cargador deriva las
-- dos columnas, así que se reconstruyen sin recargar. Un volumen cargado después de la
-- 04 no la necesita.
--
-- El mapeo tiene que coincidir con el de `entrenamiento/datos/loaders/lanl.py`:
--   outcome: `_resultado` (success… → success, fail… → failure, lo demás → unknown)
--   action:  `orientation` en minúsculas
--
-- Idempotente: sólo toca filas en unknown. `lanl-proc` y `lanl-flows` quedan afuera
-- porque su cargador también escribe unknown. Muta evidencia: dejar constancia.
-- `mutations_sync = 2` espera a que la mutación termine.

ALTER TABLE siem.events
    UPDATE
        outcome = multiIf(
            startsWith(lower(extract(raw_message, 'outcome=(\\S+)')), 'success'), 'success',
            startsWith(lower(extract(raw_message, 'outcome=(\\S+)')), 'fail'),    'failure',
            'unknown'
        ),
        action = lower(extract(raw_message, 'orientation=(\\S+)'))
    WHERE dataset = 'lanl-auth'
      AND pillar = 'identity'
      AND raw_message LIKE 'lanl auth %'
      AND outcome = 'unknown'
    SETTINGS mutations_sync = 2;
