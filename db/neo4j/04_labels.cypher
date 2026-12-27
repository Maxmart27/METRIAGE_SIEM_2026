// Agrega la super-etiqueta `:Activo` a los nodos que no la tienen (ADR-10).
//
// `MERGE` busca por etiqueta y propiedad: un `MERGE (n:Activo {id})` sobre un nodo que
// sólo es `:Host` crea un duplicado en silencio, con la actividad en uno y el backbone
// en el otro. Las etiquetas de tipo las pone el worker en cada MERGE. Acá no se
// deducen: el `id` no alcanza para saber si un nombre es un host o un usuario.
//
// `neo4j-init` lo corre en cada `up` (idempotente). Comprobación, tiene que dar 0:
//   MATCH (n) WHERE NOT n:Activo RETURN count(n)

MATCH (n) WHERE n.id IS NOT NULL AND NOT n:Activo
SET n:Activo;
