-- ClickHouse 05: el vencimiento alcanza sólo al tráfico vivo.
--
-- Las filas con `dataset` (corpus de entrenamiento y evaluación) no vencen: se cargan
-- con la fecha rebasada y un TTL parejo las borraría solas. Sacar un dataset es siempre
-- una operación explícita. La migración 07 mantiene esta condición y cambia el plazo.
--
-- `materialize_ttl_after_modify = 0`: cambia los metadatos sin reescribir las partes.

SET materialize_ttl_after_modify = 0;

ALTER TABLE siem.events
    MODIFY TTL toDateTime(event_time) + INTERVAL 90 DAY DELETE WHERE dataset = '';
