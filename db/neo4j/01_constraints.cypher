// Constraints de unicidad del grafo. Los aplica `neo4j-init` en cada `up` (idempotente).
//
// Todo nodo lleva la super-etiqueta `:Activo` más la de su tipo (ADR-10). Las entidades
// `ip` y `host` anclan su MERGE en `:Host` y el resto en `:Activo`
// (`services/common/graph.py`). Cada constraint crea su índice de respaldo.

CREATE CONSTRAINT host_id IF NOT EXISTS
FOR (h:Host) REQUIRE h.id IS UNIQUE;

// Baja de constraints sobre etiquetas que el grafo no usa.
DROP CONSTRAINT user_id IF EXISTS;
DROP CONSTRAINT device_id IF EXISTS;
DROP CONSTRAINT asset_id IF EXISTS;

// Sin unicidad, un MERGE concurrente sobre `:Activo` puede duplicar nodos. El tipo va
// dentro de la clave, así que los `id` no colisionan entre tipos.
//
// Neo4j rechaza la constraint mientras exista un índice equivalente: por eso el DROP.
// La constraint NO puede llamarse `activo_id`: su índice de respaldo hereda el nombre y
// este DROP fallaría en la segunda pasada.
DROP INDEX activo_id IF EXISTS;
CREATE CONSTRAINT activo_id_unique IF NOT EXISTS
FOR (a:Activo) REQUIRE a.id IS UNIQUE;
