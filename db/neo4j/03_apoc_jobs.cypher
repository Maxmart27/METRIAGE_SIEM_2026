// Cancela los jobs de poda de APOC y completa `last_seen` en los nodos.
//
// La poda la decide `services/maintenance/retention.py`, que puede leer los plazos de
// `soc_settings` (ADR-8). `neo4j-init` corre este archivo en cada `up`: tiene que ser
// idempotente y no registrar jobs, o habría dos autoridades podando con otros umbrales.
//
// Qué se podaría ahora, sin borrar nada:
//   docker compose run --rm graph-maintenance python -m services.maintenance.retention --once --dry-run

CALL apoc.periodic.cancel('prune-activity-edges');
CALL apoc.periodic.cancel('cleanup-orphan-nodes');

// La poda mide la inactividad desde `n.last_seen`. A los nodos que no la tienen se les
// reconstruye desde sus aristas `:CONECTO`. No pisa las existentes.
MATCH (n)-[r:CONECTO]-()
WITH n, max(r.last_seen) AS ultimo
WHERE n.last_seen IS NULL AND ultimo IS NOT NULL
SET n.last_seen = ultimo;
