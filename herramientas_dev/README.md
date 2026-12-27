# `herramientas_dev/` — utilidades de desarrollo compartidas

`db_hosts.py` redirige los nombres de red de Docker (`neo4j`, `postgres`, `clickhouse`, `redis`)
a `localhost` cuando un script corre en el host. Lo usan `demo/` y los scripts
de `entrenamiento/datos/` que abren las bases (`seed_backbone`, `nf_bulk_load` y los loaders); por eso
vive aparte y no dentro de una de las dos.

Ningún servicio la importa y ningún Dockerfile la copia. **Para entregar el sistema sin
entrenamiento ni demo, se borra junto con esas dos carpetas.** Si se conserva alguna de ellas, esta
también.
