"""Inferencia espaciotemporal por ventanas.

El `loader` arma el grafo de la ventana (relaciones desde Neo4j, features desde
ClickHouse), `scoring` lo puntúa con el STGCN (`models/`) y da de alta las alertas
en PostgreSQL. Entrypoint: `python -m services.inference.runner`.
"""
