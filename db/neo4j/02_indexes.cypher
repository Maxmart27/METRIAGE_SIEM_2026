// Índices sobre `last_seen` de las aristas de actividad, para la poda por TTL
// (`services/maintenance/retention.py`, ADR-8).
//
// Un índice de relación cubre un solo tipo, así que hay uno por cada clase de
// `services/common/graph.py::ACTIVITY_RELS`. Si falta uno, la poda sigue siendo correcta
// pero recorre todas las aristas de ese tipo. Los índices por `id` los crea 01.

CREATE INDEX conecto_last_seen IF NOT EXISTS
FOR ()-[r:CONECTO]-() ON (r.last_seen);

CREATE INDEX autentico_en_last_seen IF NOT EXISTS
FOR ()-[r:AUTENTICO_EN]-() ON (r.last_seen);

CREATE INDEX ejecuto_last_seen IF NOT EXISTS
FOR ()-[r:EJECUTO]-() ON (r.last_seen);

CREATE INDEX pidio_last_seen IF NOT EXISTS
FOR ()-[r:PIDIO]-() ON (r.last_seen);

CREATE INDEX consulto_last_seen IF NOT EXISTS
FOR ()-[r:CONSULTO]-() ON (r.last_seen);

// RESERVADO: ningún código escribe ni lee `archived`.
CREATE INDEX host_archived IF NOT EXISTS
FOR (h:Host) ON (h.archived);
